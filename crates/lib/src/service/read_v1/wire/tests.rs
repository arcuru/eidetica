use std::time::Duration;

use prost::Message;
use tokio::{sync::watch, time::timeout};

use super::{
    Capabilities, Capture, MAX_DELEGATION_STEPS, MESSAGE_BYTES, Query, REVISION, ReadInput,
    identity, query, read_input,
};
use crate::{
    Database, DatabaseKey, Error, Instance, NewAccount, PrivateKey,
    auth::{
        AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey,
        TreeReference, validation::delegation::MAX_DELEGATION_TIPS,
    },
    backend::database::InMemory,
    crdt::Doc,
    service::read_v1::{ReadClient, ReadError, ReadServer},
    state::{ReadScope, StateError, StateReader},
};

#[test]
fn instance_metadata_capability_ignores_retired_tags() {
    for tag in [3u8, 4, 5, 6, 7, 8, 12] {
        let reply = Capabilities::decode(&[tag << 3, 1][..]).unwrap();
        assert!(!reply.instance_metadata, "retired tag {tag}");
    }
}

#[test]
fn local_account_listing_negotiates_only_tag_16() {
    let encoded = Capabilities {
        list_local_accounts: true,
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(encoded, [0x80, 0x01, 1]); // tag 16, varint true
    let current = Capabilities::decode(encoded.as_slice()).unwrap();
    assert!(current.list_local_accounts);
    assert!(!current.instance_metadata);
    for old in [[0x40, 1], [0x78, 1]] {
        assert!(
            !Capabilities::decode(old.as_slice())
                .unwrap()
                .list_local_accounts
        );
    }
}

#[test]
fn pending_access_listing_negotiates_only_tag_9() {
    let encoded = Capabilities {
        list_pending_access_requests: true,
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(encoded, [0x48, 1]); // tag 9, varint true
    let current = Capabilities::decode(encoded.as_slice()).unwrap();
    assert!(current.list_pending_access_requests);
    assert!(!current.instance_metadata && !current.list_local_accounts);
    for older in [&[][..], &[0x38, 1, 0x40, 1], &[0x78, 1, 0x80, 0x01, 1]] {
        assert!(
            !Capabilities::decode(older)
                .unwrap()
                .list_pending_access_requests
        );
    }
}

#[test]
fn instance_metadata_capability_emits_only_tag_15() {
    #[derive(Clone, PartialEq, Message)]
    struct DraftMetadataCapability {
        #[prost(bool, tag = "7")]
        instance_metadata: bool,
    }

    assert!(Capabilities::default().encode_to_vec().is_empty());
    let encoded = Capabilities {
        instance_metadata: true,
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(encoded, [0x78, 1]); // tag 15, varint true
    assert!(
        Capabilities::decode(encoded.as_slice())
            .unwrap()
            .instance_metadata
    );
    assert!(
        !DraftMetadataCapability::decode(encoded.as_slice())
            .unwrap()
            .instance_metadata
    );
}

async fn with_capture<F>(check: impl FnOnce(Instance, Database, ReadClient) -> F)
where
    F: Future<Output = crate::Result<()>>,
{
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.sock");
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let owner = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner, Doc::new())
        .await
        .unwrap();
    let server = ReadServer::bind(instance.clone(), &path).await.unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let client = ReadClient::connect(&path).await.unwrap();
    let result = check(instance, db, client).await;
    drop(stop);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn capture_preserves_native_name_only_hints() {
    with_capture(|instance, db, client| async move {
        let signing_key = PrivateKey::generate();
        let mut mismatches = Vec::new();
        for name in [String::new(), "*".into(), "é".repeat(129)] {
            let key = DatabaseKey::with_identity(signing_key.clone(), SigKey::from_name(&name));
            let public = key.public_key();
            let grant = AuthKey::active(Some(&name), Permission::Read);
            db.with_transaction(|tx| async move {
                tx.get_settings()?.set_auth_key(&public, grant).await
            })
            .await?;
            let root = db.root_id();
            let native = StateReader::new(&instance, &key)
                .capture(root, ReadScope::Verified)
                .await?;
            let result = client.capture(&key, root).await;
            if !matches!(&result, Ok(source) if source.at == native) {
                mismatches.push(format!("name of {} bytes: {result:?}", name.len()));
            }
        }
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn capture_preserves_native_global_hint_precedence() {
    with_capture(|instance, db, client| async move {
        db.with_transaction(|tx| async move {
            tx.get_settings()?
                .set_global_auth_key(AuthKey::active(None, Permission::Read))
                .await
        })
        .await?;
        let signer = DatabaseKey::new(PrivateKey::generate());
        let hint = KeyHint {
            name: Some("unregistered-name".into()),
            ..KeyHint::global(&signer.public_key())
        };
        let root = db.root_id();
        let mismatch = DatabaseKey::with_identity(
            signer.signing_key().clone(),
            SigKey::Direct {
                hint: KeyHint {
                    pubkey: Some(PrivateKey::generate().public_key()),
                    ..hint.clone()
                },
            },
        );
        assert!(matches!(
            StateReader::new(&instance, &mismatch)
                .capture(root, ReadScope::Verified)
                .await,
            Err(Error::State(StateError::Denied))
        ));
        assert!(matches!(
            client.capture(&mismatch, root).await,
            Err(ReadError::Denied)
        ));

        let key = DatabaseKey::with_identity(signer.signing_key().clone(), SigKey::Direct { hint });
        let native = StateReader::new(&instance, &key)
            .capture(root, ReadScope::Verified)
            .await?;
        let result = client.capture(&key, root).await;
        assert!(
            matches!(&result, Ok(source) if source.at == native),
            "{result:?}"
        );
        Ok(())
    })
    .await;
}

#[tokio::test]
async fn capture_preserves_native_delegation_validation() {
    with_capture(|instance, db, client| async move {
        let owner = DatabaseKey::new(PrivateKey::generate());
        let child = Database::create(&instance, owner, Doc::new()).await?;
        let signer = DatabaseKey::new(PrivateKey::generate());
        let public = signer.public_key();
        child
            .with_transaction(|tx| async move {
                tx.get_settings()?
                    .set_auth_key(&public, AuthKey::active(None, Permission::Read))
                    .await
            })
            .await?;
        let pointer = DelegatedTreeRef {
            permission_bounds: PermissionBounds {
                min: None,
                max: Permission::Read,
            },
            tree: TreeReference {
                root: child.root_id().clone(),
                tips: child.snapshot().await?.into_tips(),
            },
        };
        db.with_transaction(
            |tx| async move { tx.get_settings()?.add_delegated_tree(pointer).await },
        )
        .await?;
        let root = db.root_id();
        let delegated = |count, hint| {
            DatabaseKey::with_identity(
                signer.signing_key().clone(),
                SigKey::Delegation {
                    path: vec![DelegationStep {
                        tree: child.root_id().clone(),
                        // This tip belongs to the target, not the delegated child.
                        tips: vec![root.clone(); count],
                    }],
                    hint,
                },
            )
        };
        let key = delegated(
            MAX_DELEGATION_TIPS,
            KeyHint::from_pubkey(&signer.public_key()),
        );
        let native = StateReader::new(&instance, &key)
            .capture(root, ReadScope::Verified)
            .await?;
        let result = client.capture(&key, root).await;
        assert!(
            matches!(&result, Ok(source) if source.at == native),
            "{result:?}"
        );

        for (count, hint) in [
            (0, KeyHint::global(&signer.public_key())),
            (
                MAX_DELEGATION_TIPS + 1,
                KeyHint::from_pubkey(&signer.public_key()),
            ),
        ] {
            let key = delegated(count, hint);
            assert!(matches!(
                StateReader::new(&instance, &key)
                    .capture(root, ReadScope::Verified)
                    .await,
                Err(Error::State(StateError::Denied))
            ));
            let result = client.capture(&key, root).await;
            assert!(matches!(result, Err(ReadError::Denied)), "{result:?}");
        }
        Ok(())
    })
    .await;
}

#[test]
fn capture_bounds_identity_before_query_serialization() {
    let key = DatabaseKey::new(PrivateKey::generate());
    let public = key.public_key();
    let delegation = SigKey::Delegation {
        path: vec![
            DelegationStep {
                tree: Default::default(),
                tips: Vec::new()
            };
            MAX_DELEGATION_STEPS + 1
        ],
        hint: KeyHint::from_pubkey(&public),
    };
    let path = identity(&delegation, &public);
    let name = identity(&SigKey::from_name("n".repeat(MESSAGE_BYTES)), &public);
    assert!(matches!(path, Err(ReadError::LocalLimit)), "path: {path:?}");
    assert!(matches!(name, Err(ReadError::LocalLimit)), "oversized name");
}

#[tokio::test]
async fn capture_bounds_the_full_query_envelope() {
    with_capture(|instance, db, client| async move {
        let signing_key = PrivateKey::generate();
        let public = signing_key.public_key();
        let root = db.root_id();
        let encoded_len = |name: &str| {
            ReadInput {
                frame: Some(read_input::Frame::Query(Query {
                    revision: REVISION,
                    database: root.to_string(),
                    public_key: public.to_prefixed_string(),
                    identity: Some(identity(&SigKey::from_name(name), &public).unwrap()),
                    require: Vec::new(),
                    operation: Some(query::Operation::Capture(Capture {})),
                })),
            }
            .encoded_len()
        };
        // Start close enough that the nested length delimiters have the same
        // width after resizing. Measure the actual message, not just the name.
        let mut name = "n".repeat(MESSAGE_BYTES - 1);
        name.truncate(name.len() - (encoded_len(&name) - MESSAGE_BYTES));
        assert_eq!(encoded_len(&name), MESSAGE_BYTES);

        let fitting = DatabaseKey::with_identity(signing_key.clone(), SigKey::from_name(&name));
        let grant = AuthKey::active(Some(&name), Permission::Read);
        name.push('n');
        assert_eq!(encoded_len(&name), MESSAGE_BYTES + 1);
        let overflowing = DatabaseKey::with_identity(signing_key, SigKey::from_name(name));

        db.with_transaction(
            |tx| async move { tx.get_settings()?.set_auth_key(&public, grant).await },
        )
        .await?;
        let native = StateReader::new(&instance, &fitting)
            .capture(root, ReadScope::Verified)
            .await?;
        let result = client.capture(&fitting, root).await;
        assert!(
            matches!(&result, Ok(source) if source.at == native),
            "{result:?}"
        );

        let result = client.capture(&overflowing, root).await;
        assert!(matches!(result, Err(ReadError::LocalLimit)), "{result:?}");
        Ok(())
    })
    .await;
}
