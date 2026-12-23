use eidetica::{
    Database, Error, ID, Instance, PrivateKey, PublicKey, Result, Transaction,
    auth::{
        crypto::verify_entry_signature,
        types::{AuthKey, Permission},
    },
    crdt::Doc,
    store::DocStore,
};

enum Client {
    Direct,
    #[cfg(all(unix, feature = "service"))]
    Unix,
}

struct Fixture {
    host: Instance,
    owner: Database,
    actor: Database,
    actor_key: PublicKey,
    #[cfg(all(unix, feature = "service"))]
    service: Option<UnixClient>,
}

impl Fixture {
    async fn new(client: Client, permission: Permission) -> Result<Self> {
        let host = crate::helpers::test_local_instance().await;
        let mut owner = host.login_account("admin", "").await?;
        let owner_key = owner.get_default_key()?;
        let owner_db = owner.create_database(Doc::new(), &owner_key).await?;
        let actor_key = PrivateKey::generate();
        let grant = owner_db.new_transaction().await?;
        set_permission(&grant, &actor_key.public_key(), permission).await?;
        grant.commit().await?;

        #[cfg(all(unix, feature = "service"))]
        let mut service = None;
        let actor = match client {
            Client::Direct => Database::open(&host, owner_db.root_id()).await?,
            #[cfg(all(unix, feature = "service"))]
            Client::Unix => {
                let (unix, actor) = UnixClient::start(&host, &owner_db, &actor_key).await?;
                service = Some(unix);
                actor
            }
        };
        let public_key = actor_key.public_key();
        let actor = actor.with_key(actor_key);
        assert_eq!(actor.current_permission().await?, permission);
        Ok(Self {
            host,
            owner: owner_db,
            actor,
            actor_key: public_key,
            #[cfg(all(unix, feature = "service"))]
            service,
        })
    }

    async fn stop(self) -> Result<()> {
        #[cfg(all(unix, feature = "service"))]
        if let Some(service) = self.service {
            drop(service.shutdown);
            service.task.await.expect("service task")?;
        }
        Ok(())
    }

    async fn change_actor_permission(&self, permission: Permission) -> Result<()> {
        let tx = self.owner.new_transaction().await?;
        set_permission(&tx, &self.actor_key, permission).await?;
        tx.commit().await?;
        assert_eq!(self.actor.current_permission().await?, permission);
        Ok(())
    }

    async fn assert_historical(&self, id: &ID) -> Result<()> {
        assert!(self.owner.verify_entry_signature(id).await?);
        assert!(self.actor.verify_entry_signature(id).await?);
        verify_entry_signature(&self.owner.get_entry(id).await?, &self.actor_key)?;
        Ok(())
    }
}

#[cfg(all(unix, feature = "service"))]
struct UnixClient {
    _instance: Instance,
    shutdown: tokio::sync::watch::Sender<()>,
    task: tokio::task::JoinHandle<Result<()>>,
    _dir: tempfile::TempDir,
}

#[cfg(all(unix, feature = "service"))]
impl UnixClient {
    async fn start(host: &Instance, db: &Database, key: &PrivateKey) -> Result<(Self, Database)> {
        use eidetica::{auth::types::SigKey, service::ServiceServer};

        crate::helpers::create_account(host, "actor", "test-password").await?;
        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("authority.sock");
        let server = ServiceServer::bind(host.clone(), &socket).await?;
        let (shutdown, receiver) = tokio::sync::watch::channel(());
        let task = tokio::spawn(server.run(receiver));
        let instance = Instance::connect(format!("unix://{}", socket.display())).await?;
        let _login = instance.login_account("actor", "test-password").await?;
        // Prove possession to this session without giving the login key access to the target.
        Database::create(&instance, key.clone(), Doc::new()).await?;
        let actor = Database::open_remote(
            &instance,
            instance.remote_connection().expect("Unix connection"),
            db.root_id(),
            SigKey::from_pubkey(&key.public_key()),
        )
        .await?;
        Ok((
            Self {
                _instance: instance,
                shutdown,
                task,
                _dir: dir,
            },
            actor,
        ))
    }
}

async fn set_permission(tx: &Transaction, key: &PublicKey, permission: Permission) -> Result<()> {
    tx.get_settings()?
        .set_auth_key(key, AuthKey::active(None, permission))
        .await
}

fn assert_refused(error: Error) {
    assert!(
        matches!(error, Error::Transaction(ref cause)
        if matches!(**cause, eidetica::transaction::TransactionError::EntryValidationFailed)),
        "unexpected error: {error}"
    );
}

async fn check_admin_downgrade(client: Client) -> Result<()> {
    let f = Fixture::new(client, Permission::Admin(10)).await?;
    let recipient = PrivateKey::generate().public_key();
    let tx = f.actor.new_transaction().await?;
    tx.get_store::<DocStore>("_settings")
        .await?
        .set("installation", "original")
        .await?;
    let granted = PrivateKey::generate().public_key();
    set_permission(&tx, &granted, Permission::Write(10)).await?;
    let installed = tx.commit_if_current().await?;
    assert!(
        Database::can_access(&f.host, f.owner.root_id(), &granted, &Permission::Write(10)).await?
    );
    assert_eq!(
        f.owner
            .get_settings()
            .await?
            .as_doc_store()
            .try_get("installation")
            .await?,
        Some("original".into()),
    );

    let staged = f.actor.new_transaction().await?;
    staged
        .get_store::<DocStore>("_settings")
        .await?
        .set("installation", "replacement")
        .await?;
    set_permission(&staged, &recipient, Permission::Write(10)).await?;
    assert_eq!(f.actor.current_permission().await?, Permission::Admin(10));
    // Keep Write so a check that treats every commit as a data write cannot pass.
    f.change_actor_permission(Permission::Write(10)).await?;
    let before = f.owner.snapshot().await?;
    let entry_count = f.owner.get_all_entries().await?.len();

    let result = staged.commit_if_current().await;
    assert_refused(result.expect_err("stale Admin must not install settings or grant Write"));
    assert_eq!(f.owner.snapshot().await?, before);
    assert_eq!(f.owner.get_all_entries().await?.len(), entry_count);
    assert_eq!(
        f.owner
            .get_settings()
            .await?
            .as_doc_store()
            .try_get("installation")
            .await?,
        Some("original".into()),
    );
    assert!(
        !Database::can_access(&f.host, f.owner.root_id(), &recipient, &Permission::Read).await?
    );
    f.assert_historical(&installed).await?;
    f.stop().await
}

async fn stage_issue(tx: &Transaction, issue: &str, title: &str) -> Result<()> {
    tx.get_store::<DocStore>("issues")
        .await?
        .set(issue, title)
        .await?;
    tx.get_store::<DocStore>("issue_index")
        .await?
        .set(title, issue)
        .await
}

async fn assert_issue_readback(db: &Database) -> Result<()> {
    let issues = db.get_store_viewer::<DocStore>("issues").await?;
    let index = db.get_store_viewer::<DocStore>("issue_index").await?;
    assert_eq!(issues.try_get("issue-1").await?, Some("published".into()));
    assert_eq!(index.try_get("published").await?, Some("issue-1".into()));
    assert_eq!(issues.try_get("issue-2").await?, None);
    assert_eq!(index.try_get("refused").await?, None);
    Ok(())
}

async fn check_write_loss(client: Client) -> Result<()> {
    let f = Fixture::new(client, Permission::Write(10)).await?;
    let tx = f.actor.new_transaction().await?;
    stage_issue(&tx, "issue-1", "published").await?;
    let published = tx.commit_if_current().await?;
    assert_issue_readback(&f.owner).await?;

    let staged = f.actor.new_transaction().await?;
    stage_issue(&staged, "issue-2", "refused").await?;
    assert_eq!(f.actor.current_permission().await?, Permission::Write(10));
    // Retain Read so the Unix client can still read its historical transaction context.
    f.change_actor_permission(Permission::Read).await?;
    let before = f.owner.snapshot().await?;
    let entry_count = f.owner.get_all_entries().await?.len();

    let result = staged.commit_if_current().await;
    assert_refused(result.expect_err("stale Write must not publish an Issue or index row"));
    assert_eq!(f.owner.snapshot().await?, before);
    assert_eq!(f.owner.get_all_entries().await?.len(), entry_count);
    assert_issue_readback(&f.owner).await?;
    assert_issue_readback(&f.actor).await?;
    f.assert_historical(&published).await?;
    f.stop().await
}

#[tokio::test]
async fn test_current_authority_commit_admin_downgrade_direct() -> Result<()> {
    check_admin_downgrade(Client::Direct).await
}

#[tokio::test]
async fn test_current_authority_commit_write_loss_direct() -> Result<()> {
    check_write_loss(Client::Direct).await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn conditional_writers_share_one_frontier_across_direct_and_unix() -> Result<()> {
    let f = Fixture::new(Client::Unix, Permission::Write(10)).await?;
    let control = f.owner.new_transaction().await?;
    stage_issue(&control, "control", "direct control").await?;
    control.commit_if_current().await?;

    let direct = f.owner.new_transaction().await?;
    let unix = f.actor.new_transaction().await?;
    stage_issue(&direct, "first", "direct").await?;
    stage_issue(&unix, "second", "unix").await?;
    let count = f.owner.get_all_entries().await?.len();
    let results = tokio::join!(direct.commit_if_current(), unix.commit_if_current());
    let (winner, refused) = match results {
        (Ok(id), Err(error)) | (Err(error), Ok(id)) => (id, error),
        _ => panic!("exactly one writer should advance the shared frontier"),
    };
    assert_refused(refused);
    assert_eq!(f.owner.get_all_entries().await?.len(), count + 1);
    assert_eq!(
        f.actor.snapshot().await?,
        eidetica::Snapshot::from([winner])
    );
    f.stop().await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn test_current_authority_commit_admin_downgrade_unix() -> Result<()> {
    check_admin_downgrade(Client::Unix).await
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn test_current_authority_commit_write_loss_unix() -> Result<()> {
    check_write_loss(Client::Unix).await
}
