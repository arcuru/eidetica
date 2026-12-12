use std::{sync::OnceLock, time::Duration};

use tokio::sync::mpsc;

use super::*;
use crate::{
    NewAccount,
    account::{Account, Identity, SyncSettings},
    auth::{AuthKey, AuthSettings, types::PermissionBounds},
    backend::database::InMemory,
    database::DatabaseKey,
    store::DocStore,
    sync::{
        background::SyncCommand,
        handler::SyncHandler,
        protocol::{BootstrapResponse, RequestContext},
    },
};

struct Fixture {
    instance: Instance,
    sync: Sync,
    handler: SyncHandlerImpl,
    account: Account,
    sharing: Database,
    identity: Identity,
    member: PrivateKey,
    hints: Snapshot,
    auth: AuthSettings,
}

impl Fixture {
    async fn new(backend: Box<dyn BackendImpl>) -> Result<Self> {
        let (instance, mut owner) =
            Instance::create_backend(backend, NewAccount::passwordless("owner")).await?;
        let admin = owner.get_default_key()?;
        let identity = owner.create_identity("team", &admin).await?;
        let member = PrivateKey::generate();
        let delegation = identity
            .as_delegation(PermissionBounds {
                min: None,
                max: Permission::Write(30),
            })
            .await?;
        identity
            .add_key(
                &member.public_key(),
                AuthKey::active(None, Permission::Write(5)),
            )
            .await?;
        let hints = identity.database().snapshot().await?;
        let mut auth = AuthSettings::new();
        auth.add_key(&admin, AuthKey::active(None, Permission::Admin(0)))?;
        auth.add_delegated_tree(delegation)?;
        let account = Account::create(
            &instance,
            DatabaseKey::new(owner.get_signing_key(&admin)?),
            "private",
            auth.clone(),
        )
        .await?;
        owner
            .track_database(account.id(), &admin, SyncSettings::disabled())
            .await?;
        let sharing = owner.open_database_with_key(account.id(), &admin).await?;
        sharing.share().await?;
        let sync = Sync::new(instance.clone()).await?;
        let handler = SyncHandlerImpl::new(instance.clone(), sync.sync_tree_root_id().clone());
        Ok(Self {
            instance,
            sync,
            handler,
            account,
            sharing,
            identity,
            member,
            hints,
            auth,
        })
    }

    fn pull(&self) -> DelegatedPull {
        self.sign(
            self.account.id(),
            self.identity.root_id(),
            self.hints.clone(),
        )
    }

    fn sign(&self, tree: &ID, identity: &ID, hints: Snapshot) -> DelegatedPull {
        DelegatedPull::sign(
            &self.member,
            &self.instance.id(),
            tree.clone(),
            identity.clone(),
            hints,
            self.instance.clock().now_millis(),
        )
    }

    async fn ask(&self, pull: DelegatedPull) -> SyncResponse {
        self.handler
            .handle_request(
                &SyncRequest::DelegatedPullV1(pull),
                &RequestContext::default(),
            )
            .await
    }

    async fn write(&self, value: &str) -> Result<()> {
        let tx = self.account.database().new_transaction().await?;
        tx.get_store::<DocStore>("notes")
            .await?
            .set("text", value)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

fn assert_refused(response: SyncResponse) {
    assert_eq!(
        response,
        SyncResponse::Error("delegated pull refused".into())
    );
}

async fn check_frontier_moves(backend: Box<dyn BackendImpl>) -> Result<()> {
    let f = Fixture::new(backend).await?;
    f.write("first private entry").await?;
    let request = f.pull();
    let SyncResponse::DelegatedPullEntriesV1(response) = f.ask(request.clone()).await else {
        panic!("initial proof did not authorize the pull");
    };
    assert_eq!(response.tips, f.account.database().snapshot().await?);
    assert!(response.entries.len() >= 2);
    let replacement = SyncHandlerImpl::new(f.instance.clone(), f.sync.sync_tree_root_id().clone());
    assert_refused(
        replacement
            .serve_delegated_pull(&request, async || {})
            .await,
    );
    assert_refused(f.ask(request).await);
    let stale = DelegatedPull::sign(
        &f.member,
        &f.instance.id(),
        f.account.id().clone(),
        f.identity.root_id().clone(),
        f.hints.clone(),
        f.instance.clock().now_millis() - 120_000,
    );
    assert_refused(f.ask(stale).await);

    let identity_before = f.identity.database().snapshot().await?;
    let target_before = f.account.database().snapshot().await?;
    assert_refused(
        f.handler
            .serve_delegated_pull(&f.pull(), async || {
                f.write("target advanced while assembling").await.unwrap();
            })
            .await,
    );
    assert_ne!(target_before, f.account.database().snapshot().await?);
    assert_eq!(identity_before, f.identity.database().snapshot().await?);
    let SyncResponse::DelegatedPullEntriesV1(response) = f.ask(f.pull()).await else {
        panic!("fresh request should capture the new unchanged cut");
    };
    let target_after = f.account.database().snapshot().await?;
    assert_eq!(response.tips, target_after);

    // Policy also contributes a cut: disable after building the same response.
    assert_refused(
        f.handler
            .serve_delegated_pull(&f.pull(), async || {
                f.sharing.stop_sharing().await.unwrap();
                f.sync.initialize_account_settings().await.unwrap();
            })
            .await,
    );
    assert!(!f.sharing.is_shared().await?);
    assert_refused(f.ask(f.pull()).await);
    f.sharing.share().await?;
    f.sync.initialize_account_settings().await?;
    assert!(matches!(
        f.ask(f.pull()).await,
        SyncResponse::DelegatedPullEntriesV1(_)
    ));

    assert_refused(
        f.handler
            .serve_delegated_pull(&f.pull(), async || {
                f.identity
                    .add_key(
                        &PrivateKey::generate().public_key(),
                        AuthKey::active(None, Permission::Read),
                    )
                    .await
                    .unwrap();
            })
            .await,
    );
    let identity_advanced = f.identity.database().snapshot().await?;
    assert_ne!(identity_before, identity_advanced);
    assert_eq!(target_after, f.account.database().snapshot().await?);
    assert!(matches!(
        f.ask(f.pull()).await,
        SyncResponse::DelegatedPullEntriesV1(_)
    ));

    assert_refused(
        f.handler
            .serve_delegated_pull(&f.pull(), async || {
                f.identity.revoke_key(&f.member.public_key()).await.unwrap();
            })
            .await,
    );
    assert_ne!(identity_advanced, f.identity.database().snapshot().await?);
    assert_eq!(target_after, f.account.database().snapshot().await?);
    assert_eq!(
        f.account
            .database()
            .get_settings()
            .await?
            .auth_snapshot()
            .await?
            .as_doc(),
        f.auth.as_doc()
    );
    assert_refused(f.ask(f.pull()).await);
    Ok(())
}

#[tokio::test]
async fn delegated_pull_inmemory_cuts_and_policy_at_handoff() -> Result<()> {
    Box::pin(check_frontier_moves(Box::new(InMemory::new()))).await
}

#[tokio::test]
async fn delegated_pull_split_cuts_and_policy_at_handoff() -> Result<()> {
    let split =
        crate::backend::SplitBackend::new(Box::new(InMemory::new()), Box::new(InMemory::new()));
    Box::pin(check_frontier_moves(Box::new(split))).await
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn delegated_pull_sqlite_cuts_and_policy_at_handoff() -> Result<()> {
    use crate::backend::database::Sqlite;
    Box::pin(check_frontier_moves(Box::new(Sqlite::in_memory().await?))).await
}

#[tokio::test]
async fn delegated_pull_no_alternate_path_or_unverified_proof() -> Result<()> {
    let f = Fixture::new(Box::new(InMemory::new())).await?;
    let mut owner = f.instance.login_account("owner", "").await?;
    let admin = owner.get_default_key()?;
    let alternate = owner.create_identity("alternate", &admin).await?;
    alternate
        .add_key(
            &f.member.public_key(),
            AuthKey::active(None, Permission::Write(5)),
        )
        .await?;
    let proof = alternate.database().snapshot().await?;
    assert!(matches!(
        f.ask(f.pull()).await,
        SyncResponse::DelegatedPullEntriesV1(_)
    ));
    // The same member can use the declared path, not this fully verified but
    // undeclared one. The peer must not discover the working Identity instead.
    assert_refused(
        f.ask(f.sign(f.account.id(), alternate.root_id(), proof))
            .await,
    );
    let child = Entry::builder(f.identity.root_id().clone())
        .add_parent(f.hints.tips()[0].clone())
        .set_height(20)
        .build()?;
    let backend = f.instance.require_local_engine()?;
    backend.put(child.clone()).await?;
    assert_eq!(
        backend.get_verification_status(&child.id()).await?,
        VerificationStatus::Unverified
    );
    assert_refused(
        f.ask(f.sign(
            f.account.id(),
            f.identity.root_id(),
            Snapshot::from([child.id()]),
        ))
        .await,
    );
    assert_refused(
        f.ask(f.sign(
            f.account.id(),
            f.identity.root_id(),
            Snapshot::from([ID::from_bytes("missing proof")]),
        ))
        .await,
    );
    let public_only = PrivateKey::generate();
    let request = DelegatedPull::sign(
        &public_only,
        &f.instance.id(),
        f.account.id().clone(),
        f.identity.root_id().clone(),
        f.hints.clone(),
        f.instance.clock().now_millis(),
    );
    assert_refused(f.ask(request).await);
    assert!(f.sync.pending_bootstrap_requests().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn delegated_pull_never_downgrades_or_imports_an_incomplete_closure() -> Result<()> {
    let f = Fixture::new(Box::new(InMemory::new())).await?;
    f.write("two entries or more").await?;
    let SyncResponse::DelegatedPullEntriesV1(good) = f.ask(f.pull()).await else {
        panic!("control: v1 handler should serve a complete closure");
    };
    let mut incomplete = good.clone();
    incomplete.entries.pop(); // Retain the advertised tip, omit its body.
    let legacy = SyncResponse::Bootstrap(BootstrapResponse {
        tree_id: f.account.id().clone(),
        root_entry: good.entries[0].clone(),
        all_entries: good.entries[1..].to_vec(),
        key_approved: true,
        granted_permission: Some(Permission::Read),
    });
    let (client, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("client"),
    )
    .await?;
    let identity_entries = f
        .instance
        .require_local_engine()?
        .get_tree(f.identity.root_id())
        .await?;
    client
        .put_remote_entries(f.identity.root_id(), identity_entries)
        .await?;
    let mut sync = Sync::new(client.clone()).await?;
    let (tx, mut rx) = mpsc::channel(1);
    sync.background_tx = OnceLock::from(tx);
    let serving_key = f.instance.signing_key()?.clone();
    let mut command_count = 0;
    let script = async {
        // No legacy handshake on an unsupported peer. A subsequent, v1-capable
        // peer cannot substitute a legacy or an incomplete success response.
        for outcome in [
            None,
            Some(legacy),
            Some(SyncResponse::DelegatedPullEntriesV1(incomplete)),
            Some(SyncResponse::DelegatedPullEntriesV1(good)),
        ] {
            let SyncCommand::SendRequest {
                request, response, ..
            } = rx.recv().await.unwrap()
            else {
                panic!("expected v1 route probe");
            };
            let SyncRequest::DelegatedPullProbeV1(nonce) = request.as_ref() else {
                panic!("v1 required: {request:?}");
            };
            command_count += 1;
            let Some(outcome) = outcome else {
                response
                    .send(Ok(SyncResponse::Error("unknown variant".into())))
                    .unwrap();
                continue;
            };
            response
                .send(Ok(SyncResponse::DelegatedPullPeerV1(DelegatedPullPeer {
                    key: serving_key.public_key(),
                    signature: create_challenge_response(
                        delegated_probe_bytes(nonce),
                        &serving_key,
                    ),
                })))
                .unwrap();
            let SyncCommand::SendRequest {
                request, response, ..
            } = rx.recv().await.unwrap()
            else {
                panic!("expected v1 fetch");
            };
            assert!(matches!(request.as_ref(), SyncRequest::DelegatedPullV1(_)));
            command_count += 1;
            response.send(Ok(outcome)).unwrap();
        }
        assert!(rx.recv().await.is_none()); // no send-back on either result
    };
    let client_attempts = async {
        let addr = Address::http("scripted");
        let peer = f.instance.id();
        for _ in 0..3 {
            assert!(
                sync.pull_delegated_at(&addr, &peer, f.pull())
                    .await
                    .is_err()
            );
            assert!(!client.has_database(f.account.id()).await);
        }
        sync.pull_delegated_at(&addr, &peer, f.pull()).await?;
        assert!(client.has_database(f.account.id()).await);
        assert!(sync.list_peers().await?.is_empty());
        drop(sync);
        Ok(())
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(client_attempts, script)
    })
    .await
    .unwrap();
    assert_eq!(command_count, 7);
    result
}
