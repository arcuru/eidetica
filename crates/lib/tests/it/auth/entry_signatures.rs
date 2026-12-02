use base64ct::{Base64, Encoding};
use eidetica::{
    Database, Entry, ID, Instance, NewAccount, Result, WriteSource,
    auth::crypto::{PrivateKey, PublicKey, SigningAlgorithm},
    backend::{VerificationStatus, database::InMemory},
};

#[test]
fn test_ml_dsa_44_wire_encoding_is_strict() -> Result<()> {
    use ml_dsa::pkcs8::EncodePrivateKey;

    let ml = PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44)?;
    let ed = PrivateKey::generate();
    let public = ml.public_key();
    let encoded = public.to_string();
    let (tag, raw) = encoded.split_once(':').unwrap();
    assert_eq!(tag, "ml-dsa-44");
    assert_eq!(Base64::decode_vec(raw).unwrap().len(), 1312);
    assert_eq!(PublicKey::from_prefixed_string(&encoded)?, public);
    assert!(PublicKey::from_prefixed_string(encoded.trim_end_matches('=')).is_err());
    for wrong in ["ed25519", "ML-DSA-44", "ml-dsa-65"] {
        assert!(PublicKey::from_prefixed_string(&format!("{wrong}:{raw}")).is_err());
    }
    let ed_encoded = ed.public_key().to_string();
    let (_, ed_raw) = ed_encoded.split_once(':').unwrap();
    assert!(PublicKey::from_prefixed_string(&format!("ml-dsa-44:{ed_raw}")).is_err());

    let der = ml.to_bytes();
    let native = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed((&[7; 32]).into());
    let native_der = native.to_pkcs8_der().unwrap();
    let imported = PrivateKey::from_bytes("ml-dsa-44", native_der.as_bytes())?;
    assert_eq!(imported.to_bytes().as_slice(), native_der.as_bytes());
    assert_eq!(der.len(), 54);
    assert_eq!(
        PrivateKey::from_prefixed_string(&ml.to_prefixed_string())?.public_key(),
        public
    );
    assert!(PrivateKey::from_bytes("ed25519", &der).is_err());
    assert!(PrivateKey::from_bytes("ml-dsa-44", &ed.to_bytes()).is_err());
    let wrong_oid = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed((&[7; 32]).into())
        .to_pkcs8_der()
        .unwrap();
    assert_eq!(wrong_oid.as_bytes().len(), der.len());
    assert!(PrivateKey::from_bytes("ml-dsa-44", wrong_oid.as_bytes()).is_err());

    let message = b"entry-signature test";
    let ml_sig = ml.try_sign(message)?;
    let ed_sig = ed.try_sign(message)?;
    assert_eq!(ml_sig.len(), 2420);
    assert_ne!(
        ml_sig,
        ml.try_sign(message)?,
        "ML-DSA signing must be hedged"
    );
    public.verify(message, &ml_sig)?;
    ed.public_key().verify(message, &ed_sig)?;
    assert!(public.verify(message, &ed_sig).is_err());
    assert!(ed.public_key().verify(message, &ml_sig).is_err());
    assert!(public.verify(message, &ml_sig[..ml_sig.len() - 1]).is_err());
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_mixed_entry_signatures_reopen_and_replicate() -> Result<()> {
    use eidetica::{
        auth::{AuthKey, Permission, SigKey, crypto::verify_entry_signature},
        backend::database::Sqlite,
        crdt::Doc,
        store::DocStore,
        sync::transports::iroh::IrohTransport,
    };
    use std::time::Duration;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("mixed.sqlite");
    let (replica, mut receiver) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("receiver"),
    )
    .await?;
    let reader = receiver
        .import_private_key(
            PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44)?,
            None,
        )
        .await?;

    let (root, writes) = {
        let (source, mut owner) = Instance::create_backend(
            Box::new(Sqlite::open(&path).await?),
            NewAccount::with_password("owner", "local password"),
        )
        .await?;
        assert_eq!(owner.get_default_key()?.algorithm(), "ed25519");
        let ed = owner
            .import_private_key(
                PrivateKey::generate_with_algorithm(SigningAlgorithm::Ed25519)?,
                None,
            )
            .await?;
        let ml = owner
            .import_private_key(
                PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44)?,
                None,
            )
            .await?;
        let db = owner.create_database(Doc::new(), &ed).await?;
        let root = db.root_id().clone();
        let tx = db.new_transaction().await?;
        let settings = tx.get_settings()?;
        settings
            .set_auth_key(&ml, AuthKey::active(None, Permission::Write(1)))
            .await?;
        settings
            .set_auth_key(&reader, AuthKey::active(Some("replica"), Permission::Read))
            .await?;
        tx.commit().await?;

        let mut writes = Vec::new();
        for (field, key) in [("classical", ed), ("post-quantum", ml)] {
            let writer = owner
                .acting_as(&key, None)?
                .open_database(&source, &root)
                .await?;
            let tx = writer.new_transaction().await?;
            tx.get_store::<DocStore>("data")
                .await?
                .set(field, field)
                .await?;
            writes.push((field, key, tx.commit().await?));
        }
        (root, writes)
    };

    let source = Instance::open_backend(Box::new(Sqlite::open(&path).await?)).await?;
    let owner = source.login_account("owner", "local password").await?;
    let db = owner.open_database(&root).await?;
    for (_, key, id) in &writes {
        let restored = owner.get_signing_key(key)?;
        let proof = b"sign after reopening the local bundle";
        key.verify(proof, &restored.try_sign(proof)?)?;
        assert!(db.verify_entry_signature(id).await?);
    }

    source.enable_sync().await?;
    let sender = source.sync().unwrap();
    sender
        .register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
        .await?;
    sender.accept_connections().await?;
    let ticket = db.share_ticket().await?;
    replica.enable_sync().await?;
    let pull = replica.sync().unwrap();
    pull.register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
        .await?;
    assert!(!replica.has_database(&root).await);
    tokio::time::timeout(
        Duration::from_secs(20),
        pull.bootstrap_with_ticket(
            &ticket,
            &receiver.get_signing_key(&reader)?,
            "replica",
            Permission::Read,
            None,
        ),
    )
    .await
    .expect("loopback replication timed out")?;

    let replicated = receiver
        .acting_as(&reader, None)?
        .open_database(&replica, &root)
        .await?;
    let engine = replica.backend().local_engine().unwrap();
    let tx = replicated.new_transaction().await?;
    let store = tx.get_store::<DocStore>("data").await?;
    for (field, key, id) in &writes {
        let entry = replicated.get_entry(id).await?;
        assert_eq!(&entry.id(), id);
        assert_eq!(entry.to_dagcbor()?, db.get_entry(id).await?.to_dagcbor()?);
        assert_eq!(entry.auth().key, SigKey::from_pubkey(key));
        verify_entry_signature(&entry, key)?;
        assert_eq!(
            engine.get_verification_status(id).await?,
            VerificationStatus::Verified
        );
        assert!(replicated.verify_entry_signature(id).await?);
        assert_eq!(store.get_string(field).await?, *field);
    }

    // Neither a valid ungranted key nor a valid signature over someone else's
    // authorized hint can make the same Entry eligible for promotion.
    let (_, authorized, id) = &writes[1];
    let template = replicated.get_entry(id).await?;
    let outsider = PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44)?;
    let outsider_public = outsider.public_key();
    for claimed in [&outsider_public, authorized] {
        let invalid = template
            .clone()
            .with_auth(|auth| auth.key = SigKey::from_pubkey(claimed))
            .sign(&outsider)?;
        verify_entry_signature(&invalid, &outsider_public)?;
        let id = invalid.id();
        replica
            .put_entry(
                &root,
                VerificationStatus::Unverified,
                invalid,
                WriteSource::Remote,
            )
            .await?;
        replicated.verify().await?;
        assert_eq!(
            engine.get_verification_status(&id).await?,
            VerificationStatus::Failed
        );
    }
    sender.stop_server().await?;
    Ok(())
}

#[tokio::test]
async fn test_pre_ml_dsa_ed25519_history_is_unchanged() -> Result<()> {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("fixture"),
    )
    .await?;
    let root = ID::parse(ED_V0[0].0)?;
    for (cid, hex) in ED_V0 {
        let raw = hex::decode(hex).unwrap();
        let entry: Entry = serde_ipld_dagcbor::from_slice(&raw).unwrap();
        assert_eq!(entry.id(), ID::parse(cid)?);
        assert_eq!(entry.to_dagcbor()?, raw);
        instance
            .put_entry(
                &root,
                VerificationStatus::Unverified,
                entry,
                WriteSource::Remote,
            )
            .await?;
    }
    let db = Database::open(&instance, &root).await?;
    db.verify().await?;
    let engine = instance.backend().local_engine().unwrap();
    for (cid, _) in ED_V0 {
        let id = ID::parse(cid)?;
        assert_eq!(
            engine.get_verification_status(&id).await?,
            VerificationStatus::Verified
        );
        assert!(db.verify_entry_signature(&id).await?);
    }
    Ok(())
}

// Frozen v0 DAG-CBOR from an Ed25519 genesis and a DocStore write, captured
// before ML-DSA support. Keep the original bytes and CIDs, not a recipe to re-sign them.
const ED_V0: [(&str, &str); 2] = [
    (
        "bafyr4iafgfgwws6xjgasqnnc4siv5nmbe22thfx6mc5fwdqq5r4w5dn5xu",
        concat!(
            "a363736967a2636b6579a166446972656374a16468696e74a1667075626b65797834656432353531393a366b7073592b",
            "4b635567712b39564237457937462b5a56486471362b766e755351683771615252473069773d6373696778582f487162",
            "4d34796d717a3370573272514c56364654746b4a46525a59416b517844614d7937483739376c456d71332b734b786951",
            "676961444f653043556b7876594a6c78386c61577157623858612f6d757a724f42513d3d6474726565a267706172656e",
            "747380686d6574616461746158327b2273657474696e67735f74697073223a5b5d2c22656e74726f7079223a33393430",
            "3931303636383837363439343137387d68737562747265657382a36464617461422222646e616d65655f726f6f746770",
            "6172656e747380a3646461746159010f7b226368696c6472656e223a7b2261757468223a7b22446f63223a7b22636869",
            "6c6472656e223a7b226b657973223a7b22446f63223a7b226368696c6472656e223a7b22656432353531393a366b7073",
            "592b4b635567712b39564237457937462b5a56486471362b766e755351683771615252473069773d223a7b22446f6322",
            "3a7b225f61223a747275652c226368696c6472656e223a7b22737461747573223a7b2254657874223a22416374697665",
            "227d2c227065726d697373696f6e73223a7b22446f63223a7b226368696c6472656e223a7b2274797065223a7b225465",
            "7874223a2241646d696e227d2c227072696f72697479223a7b22496e74223a307d7d7d7d7d7d7d7d7d7d7d7d7d7d7d64",
            "6e616d65695f73657474696e677367706172656e747380",
        ),
    ),
    (
        "bafyr4idvfyrmjyt7liqi7ycmkre5rg3mg5q5awvqspkzbh7ac54wutgjkq",
        concat!(
            "a363736967a2636b6579a166446972656374a16468696e74a1667075626b65797834656432353531393a366b7073592b",
            "4b635567712b39564237457937462b5a56486471362b766e755351683771615252473069773d63736967785850653265",
            "374353417145746b7a383066766d2b427a572f7762704e43734d6d304b534c6d593978714b2b5a32316e3647594a4f48",
            "4d5879583454387843547434756e59396a584d36504a772f6c7232766761695743773d3d6474726565a461680164726f",
            "6f74d82a58250001711e2005314d6b4bd749812835a2e4915eb58126b53396fe60ba5b0e10ec796e8dbdbd6770617265",
            "6e747381d82a58250001711e2005314d6b4bd749812835a2e4915eb58126b53396fe60ba5b0e10ec796e8dbdbd686d65",
            "74616461746158607b2273657474696e67735f74697073223a5b2262616679723469616667666777777336786a676173",
            "716e6e6334736976356e6d6265323274686678366d633566776471713572347735646e357875225d2c22656e74726f70",
            "79223a6e756c6c7d68737562747265657382a36464617461586b7b226368696c6472656e223a7b2264617461223a7b22",
            "446f63223a7b226368696c6472656e223a7b2274797065223a7b2254657874223a22646f6373746f72653a7630227d2c",
            "22636f6e666967223a7b22446f63223a7b226368696c6472656e223a7b7d7d7d7d7d7d7d7d646e616d65665f696e6465",
            "7867706172656e747380a3646461746158257b226368696c6472656e223a7b226b6579223a7b2254657874223a227661",
            "6c7565227d7d7d646e616d65646461746167706172656e747380",
        ),
    ),
];
