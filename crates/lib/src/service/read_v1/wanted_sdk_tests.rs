use std::{slice, time::Duration};

use tokio::{sync::watch, time::timeout};

use crate::{
    ID, Instance, NewAccount, account::AccountSession, backend::database::InMemory,
    blob::MAX_WANTED_BLOBS, crdt::Doc,
};

use super::{ReadClient, ReadError, ReadServer, wire::MESSAGE_BYTES};

#[tokio::test]
async fn wanted_blobs_sdk_requires_opt_in_and_uses_the_callers_registration() {
    let (instance, mut owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let key = owner.get_default_key().unwrap();
    let db = owner.create_database(Doc::new(), &key).await.unwrap();
    let root = db.root_id();
    let extra_key = owner
        .add_private_key(Some("non-root signer"))
        .await
        .unwrap();
    let extra_db = owner.create_database(Doc::new(), &extra_key).await.unwrap();
    let signer_only = AccountSession::from_signer(&instance, owner.acting_as(&key, None).unwrap())
        .await
        .unwrap();
    owner
        .admin()
        .await
        .unwrap()
        .create_account(NewAccount::passwordless("other"))
        .await
        .unwrap();
    let mut other = instance.login_account("other", "").await.unwrap();
    let other_key = other.get_default_key().unwrap();
    let other_db = other.create_database(Doc::new(), &other_key).await.unwrap();
    let untracked = other_db.root_id();
    let dir = tempfile::tempdir().unwrap();
    let candidate = ID::from_bytes(b"replacement");
    let replacement = slice::from_ref(&candidate);

    for enabled in [false, true] {
        let path = dir
            .path()
            .join(if enabled { "on.sock" } else { "off.sock" });
        let server = ReadServer::bind(instance.clone(), &path).await.unwrap();
        let server = if enabled {
            server.with_wanted_blobs()
        } else {
            server
        };
        let (stop, shutdown) = watch::channel(());
        let task = tokio::spawn(server.run(shutdown));
        let client = ReadClient::connect(path).await.unwrap();

        if !enabled {
            assert!(matches!(
                client.wanted_blobs(&owner, root).await,
                Err(ReadError::Unsupported)
            ));
            assert!(matches!(
                client.set_wanted_blobs(&owner, root, replacement).await,
                Err(ReadError::Unsupported)
            ));
        } else {
            assert!(client.wanted_blobs(&owner, root).await.unwrap().is_empty());
            // Exact login suffices to read its pins but not to add wants with
            // a different tracked signer. That key was not proved on this RPC.
            extra_db
                .set_wanted_blobs([candidate.clone()])
                .await
                .unwrap();
            assert!(matches!(
                client
                    .set_wanted_blobs(&owner, extra_db.root_id(), &[ID::from_bytes(b"new")])
                    .await,
                Err(ReadError::Denied)
            ));
            assert_eq!(
                client
                    .wanted_blobs(&owner, extra_db.root_id())
                    .await
                    .unwrap(),
                replacement
            );

            let mut bigger_than_status: Vec<_> = (0..=crate::blob::MAX_BLOB_AVAILABILITY_BATCH)
                .map(|i| ID::from_bytes(i.to_le_bytes()))
                .collect();
            bigger_than_status.sort();
            client
                .set_wanted_blobs(&owner, root, &bigger_than_status)
                .await
                .unwrap();
            assert_eq!(
                client.wanted_blobs(&owner, root).await.unwrap(),
                bigger_than_status
            );
            assert!(
                client
                    .wanted_blobs(&owner, untracked)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(matches!(
                client
                    .set_wanted_blobs(&owner, untracked, replacement)
                    .await,
                Err(ReadError::NotTracked)
            ));
            assert!(matches!(
                client.set_wanted_blobs(&owner, untracked, &[]).await,
                Err(ReadError::NotTracked)
            ));
            assert!(
                client
                    .wanted_blobs(&other, untracked)
                    .await
                    .unwrap()
                    .is_empty()
            );

            let mut expected = [ID::from_bytes(b"first"), ID::from_bytes(b"second")];
            expected.sort();
            let duplicates = [
                expected[1].clone(),
                expected[0].clone(),
                expected[1].clone(),
            ];
            client
                .set_wanted_blobs(&owner, root, &duplicates)
                .await
                .unwrap();
            assert_eq!(client.wanted_blobs(&owner, root).await.unwrap(), expected);

            assert!(matches!(
                client.wanted_blobs(&signer_only, root).await,
                Err(ReadError::Denied)
            ));
            assert!(matches!(
                client
                    .set_wanted_blobs(&signer_only, root, replacement)
                    .await,
                Err(ReadError::Denied)
            ));
            assert!(client.wanted_blobs(&other, root).await.unwrap().is_empty());
            assert!(matches!(
                client.set_wanted_blobs(&other, root, replacement).await,
                Err(ReadError::NotTracked)
            ));
            assert_eq!(client.wanted_blobs(&owner, root).await.unwrap(), expected);

            let invalid = [candidate.clone(), ID::from_dagcbor_bytes(b"not a raw CID")];
            assert!(matches!(
                client.set_wanted_blobs(&owner, root, &invalid).await,
                Err(ReadError::InvalidData(_))
            ));
            assert_eq!(client.wanted_blobs(&owner, root).await.unwrap(), expected);

            // Each repeated CID string costs a one-byte tag and a one-byte length
            // prefix. Cross the wire cap without crossing the count cap first.
            let over_bytes = MESSAGE_BYTES / (candidate.to_string().len() + 2) + 1;
            assert!(over_bytes < MAX_WANTED_BLOBS);
            let oversized: Vec<_> = (0..=MAX_WANTED_BLOBS)
                .map(|i| ID::from_bytes(i.to_le_bytes()))
                .collect();
            for cids in [&oversized[..over_bytes], &oversized[..]] {
                assert!(
                    matches!(
                        client.set_wanted_blobs(&owner, root, cids).await,
                        Err(ReadError::LocalLimit)
                    ),
                    "accepted or misclassified {} CIDs",
                    cids.len()
                );
                assert_eq!(client.wanted_blobs(&owner, root).await.unwrap(), expected);
            }
            // An embedded writer can exceed the smaller wire limit. Never
            // truncate the durable set or translate a failed read to absence.
            db.set_wanted_blobs(oversized[..over_bytes].iter().cloned())
                .await
                .unwrap();
            assert!(matches!(
                client.wanted_blobs(&owner, root).await,
                Err(ReadError::Limit)
            ));
            assert_eq!(db.wanted_blobs().await.unwrap().len(), over_bytes);
        }

        drop((client, stop));
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
