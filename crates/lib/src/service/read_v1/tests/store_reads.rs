use super::*;
use crate::{
    Error,
    auth::{AuthKey, Permission},
    constants::{INDEX, SETTINGS},
    crdt::{CRDT, Codec},
};

const RAW: &str = "raw";
const REGISTERED: &str = "registered";
const MALFORMED: &str = "malformed";
const MAX_BYTES: usize = 64 * 1024;

#[tokio::test]
async fn store_sdk_matches_native_at_exact_main_cuts_over_uds()
-> Result<(), Box<dyn std::error::Error>> {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await?;
    let owner = key();
    let member = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id();
    let auth_key = member.public_key();
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&auth_key, AuthKey::active(None, Permission::Read))
            .await
    })
    .await?;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("read.sock");
    let server = ReadServer::bind(instance.clone(), &path)
        .await?
        .with_store_parents_delivery()
        .with_store_doc_delivery();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let client = ReadClient::connect(&path).await?;
    let base = client.capture(&member, root).await?;

    // Write raw Doc history without adding a registry entry. Advance main
    // independently so returning its tips instead of Store parents fails.
    let mut original = Doc::new();
    original.set("reference", "first");
    let tx = db.new_transaction_at(base.at.snapshot()).await?;
    tx.update_subtree(RAW, original.encode()?).await?;
    tx.update_subtree(MALFORMED, b"not a Doc").await?;
    tx.get_store::<DocStore>(REGISTERED)
        .await?
        .set("value", "registered")
        .await?;
    let first = tx.commit().await?;
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("other")
        .await?
        .set("value", "other")
        .await?;
    let other = tx.commit().await?;
    let pinned = client.capture(&member, root).await?;
    assert_eq!(pinned.at.snapshot(), &Cut::from([other.clone()]));

    let mut later = Doc::new();
    later.set("sibling", "later");
    let tx = db.new_transaction_at(base.at.snapshot()).await?;
    tx.update_subtree(RAW, later.encode()?).await?;
    let sibling = tx.commit().await?;
    let latest = client.capture(&member, root).await?;
    assert_eq!(latest.at.snapshot(), &Cut::from([other, sibling.clone()]));

    for (source, expected_parents, expected_doc) in [
        (&base, Cut::EMPTY, Doc::new()),
        (&pinned, Cut::from([first.clone()]), original.clone()),
        (
            &latest,
            Cut::from([first, sibling]),
            original.merge(&later)?,
        ),
    ] {
        let cut = source.at.snapshot();
        let native = db.new_transaction_at(cut).await?;
        for store in [RAW, REGISTERED, INDEX, SETTINGS, "unwritten"] {
            let parents = client
                .read_store_parents(&member, &source.at, store, MAX_BYTES)
                .await?;
            assert_eq!(&parents.source, source);
            assert_eq!(parents.store, store);
            assert_eq!(
                parents.parents,
                db.ops().store_snapshot_at(root, store, cut).await?
            );
            let doc = client
                .read_store_doc(&member, &source.at, store, MAX_BYTES)
                .await?;
            assert_eq!(&doc.source, source);
            assert_eq!(doc.store, store);
            assert_eq!(doc.value, native.get_full_state::<Doc>(store).await?);
            if store == RAW {
                assert_eq!(parents.parents, expected_parents);
                assert_eq!(doc.value, expected_doc);
            } else if store == "unwritten" {
                assert!(parents.parents.is_empty());
                assert!(doc.value.is_empty());
            }
        }
        // State must not reveal the unregistered Doc or reinterpret its absence.
        assert!(matches!(
            client.read_state(&member, &source.at, RAW, MAX_BYTES).await,
            Err(ReadError::StoreNotFound)
        ));
    }
    assert!(matches!(
        db.new_transaction_at(pinned.at.snapshot())
            .await?
            .get_full_state::<Doc>(MALFORMED)
            .await,
        Err(Error::Serialize(_))
    ));
    assert!(matches!(
        client
            .read_store_doc(&member, &pinned.at, MALFORMED, MAX_BYTES)
            .await,
        Err(ReadError::Incomplete)
    ));
    assert!(matches!(
        client.read_store_parents(&member, &base.at, RAW, 1).await,
        Err(ReadError::LocalLimit)
    ));
    assert!(matches!(
        client.read_store_doc(&member, &base.at, RAW, 1).await,
        Err(ReadError::LocalLimit)
    ));

    let auth_key = member.public_key();
    // Revoke from the current frontier (including both siblings), not the pinned cut.
    db.with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&auth_key).await })
        .await?;
    assert!(matches!(
        client
            .read_store_parents(&member, &pinned.at, RAW, MAX_BYTES)
            .await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client
            .read_store_doc(&member, &pinned.at, RAW, MAX_BYTES)
            .await,
        Err(ReadError::Denied)
    ));
    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test]
async fn store_sdk_requires_each_opt_in_over_uds() -> Result<(), Box<dyn std::error::Error>> {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await?;
    let owner = key();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let dir = tempfile::tempdir()?;
    for (parents, doc) in [(false, false), (true, false), (false, true)] {
        let path = dir.path().join(format!("read-{parents}-{doc}.sock"));
        let mut server = ReadServer::bind(instance.clone(), &path).await?;
        if parents {
            server = server.with_store_parents_delivery();
        }
        if doc {
            server = server.with_store_doc_delivery();
        }
        let (stop, shutdown) = watch::channel(());
        let task = tokio::spawn(server.run(shutdown));
        let client = ReadClient::connect(&path).await?;
        let source = client.capture(&owner, db.root_id()).await?;
        let got_parents = client
            .read_store_parents(&owner, &source.at, RAW, MAX_BYTES)
            .await;
        let got_doc = client
            .read_store_doc(&owner, &source.at, RAW, MAX_BYTES)
            .await;
        if parents {
            assert!(got_parents?.parents.is_empty());
        } else {
            assert!(matches!(got_parents, Err(ReadError::Unsupported)));
        }
        if doc {
            assert!(got_doc?.value.is_empty());
        } else {
            assert!(matches!(got_doc, Err(ReadError::Unsupported)));
        }
        drop((client, stop));
        timeout(Duration::from_secs(5), task).await???;
    }
    Ok(())
}

async fn scripted_store(
    kind: StoreKind,
    script: StoreScript,
) -> Result<super::super::Source, ReadError> {
    with_script(Script::Store(script), |client: ReadClient| async move {
        let (_, target) = table_cuts();
        match kind {
            StoreKind::Parents => client
                .read_store_parents(&key(), &target, RAW, MAX_BYTES)
                .await
                .map(|result| result.source),
            StoreKind::Doc => client
                .read_store_doc(&key(), &target, RAW, MAX_BYTES)
                .await
                .map(|result| result.source),
        }
    })
    .await
}

#[tokio::test]
async fn store_sdk_rejects_wrong_echo_or_incomplete_delivery() {
    use StoreScript::*;

    for kind in [StoreKind::Parents, StoreKind::Doc] {
        assert_eq!(
            scripted_store(kind, Complete).await.unwrap().at,
            table_cuts().1
        );
        for script in [
            WrongStart(|ctx| ctx.at.as_mut().unwrap().tips = vec![FIXTURE_DB.to_owned()]),
            WrongStart(|ctx| ctx.database = FIXTURE_TIP.to_owned()),
            WrongStart(|ctx| ctx.store.push('x')),
            WrongStart(|ctx| ctx.format = Format::Doc.into()),
            WrongEnd,
        ] {
            let result = scripted_store(kind, script).await;
            assert!(
                matches!(result, Err(ReadError::InvalidData(_))),
                "{script:?}: {result:?}"
            );
        }
        for script in [MissingTerminal, LostTrailers] {
            let result = scripted_store(kind, script).await;
            assert!(
                matches!(result, Err(ReadError::Incomplete)),
                "{script:?}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn store_sdk_rejects_malformed_bodies_even_after_complete() {
    use StoreScript::BadData;

    let duplicate = concat!(
        r#"["bafyr4ibjn2smxkt2elzmt77eyz7ghe2xularxakepduwve3rml5kgjc4nu","#,
        r#""bafyr4ibjn2smxkt2elzmt77eyz7ghe2xularxakepduwve3rml5kgjc4nu"]"#,
    );
    for (kind, bytes) in [
        (StoreKind::Parents, duplicate.as_bytes()),
        (StoreKind::Parents, b"[\"not a CID\"]".as_slice()),
        (StoreKind::Parents, b"{}".as_slice()),
        (StoreKind::Doc, b"[]".as_slice()),
    ] {
        let result = scripted_store(kind, BadData(bytes)).await;
        assert!(
            matches!(result, Err(ReadError::InvalidData(_))),
            "{result:?}"
        );
    }
}
