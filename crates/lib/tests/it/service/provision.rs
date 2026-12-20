//! Exercise the SDK against a real Unix daemon owning a file-backed SQLite database.

use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use eidetica::{
    Account, Error, ID, Instance, NewAccount, Result,
    account::{AccountError, ProvisionIntent, ProvisionKind},
    auth::{AuthKey, AuthSettings, Permission, crypto::PrivateKey},
    backend::{VerificationStatus, database::Sqlite},
    instance::InstanceError,
    service::{
        ServiceServer,
        protocol::{read_frame, write_frame},
    },
};
use serde_json::Value;
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{oneshot, watch},
    task::JoinHandle,
    time::timeout,
};

use super::remote_conn;
use crate::helpers::LocalBackendTestExt;

const WAIT: Duration = Duration::from_secs(30);
const ADMIN_PASSWORD: &str = "synthetic-admin-secret-1";
const LOGIN_PASSWORD: &str = "synthetic-new-account-secret-2";

async fn init(dir: &Path) -> Result<Instance> {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let (owner, _) = Instance::create_backend(
        Box::new(Sqlite::open(dir.join("history.sqlite")).await?),
        NewAccount::with_password("admin", ADMIN_PASSWORD),
    )
    .await?;
    Ok(owner)
}

async fn reopen(dir: &Path) -> Result<Instance> {
    Instance::open_backend(Box::new(Sqlite::open(dir.join("history.sqlite")).await?)).await
}

struct Daemon {
    shutdown: watch::Sender<()>,
    task: JoinHandle<Result<()>>,
}

impl Daemon {
    async fn bind(owner: Instance, socket: &Path) -> Result<Self> {
        let server = ServiceServer::bind(owner, socket).await?;
        let (shutdown, rx) = watch::channel(());
        Ok(Self {
            shutdown,
            task: tokio::spawn(server.run(rx)),
        })
    }

    async fn stop(self) -> Result<()> {
        drop(self.shutdown);
        timeout(WAIT, self.task)
            .await
            .expect("daemon did not shut down")
            .unwrap()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Mutation {
    Provision,
    Register,
    Submit(ID),
}

// Never retain or print payloads. Scan decoded strings and byte arrays for the
// test passwords even on login/challenge frames, and record only public operations.
fn assert_no_password(frame: &Value) {
    match frame {
        Value::String(text) => {
            for password in [ADMIN_PASSWORD, LOGIN_PASSWORD] {
                assert!(!text.contains(password), "plaintext password on the wire");
            }
        }
        Value::Array(values) => {
            for password in [ADMIN_PASSWORD, LOGIN_PASSWORD] {
                assert!(
                    !values.windows(password.len()).any(|window| window
                        .iter()
                        .zip(password.bytes())
                        .all(|(value, byte)| value.as_u64() == Some(u64::from(byte)))),
                    "plaintext password bytes on the wire"
                );
            }
            values.iter().for_each(assert_no_password);
        }
        Value::Object(fields) => fields.values().for_each(assert_no_password),
        _ => {}
    }
}

// These SDK calls do not subscribe to notifications or pipeline requests.
// Only the provisioning reply is withheld; the real daemon processes every
// forwarded request, including its normal authentication and storage checks.
#[derive(Default)]
enum Delivery {
    #[default]
    Forward,
    LoseInstalled,
    CancelAfterDispatch {
        forwarded: oneshot::Sender<()>,
        cancelled: oneshot::Receiver<()>,
    },
}

struct Proxy {
    dir: tempfile::TempDir,
    task: JoinHandle<()>,
    mutations: Arc<Mutex<Vec<Mutation>>>,
}

impl Proxy {
    fn bind(target: &Path, delivery: Delivery) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let listener = UnixListener::bind(dir.path().join("proxy.sock"))?;
        let target = target.to_owned();
        let mutations = Arc::new(Mutex::new(Vec::new()));
        let trace = mutations.clone();
        let task = tokio::spawn(async move {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut server = UnixStream::connect(target).await.unwrap();
            let mut delivery = Some(delivery);
            // The initial handshake also has exactly one reply.
            while let Some(request) = read_frame::<_, Value>(&mut client).await.unwrap() {
                assert_no_password(&request);
                let provision = request.get("ProvisionLocalAccount").is_some();
                let db = &request["AuthenticatedDb"];
                let mutation = if provision {
                    Some(Mutation::Provision)
                } else if request.get("RegisterLocalAccount").is_some() {
                    Some(Mutation::Register)
                } else if db["op"].get("SubmitSignedEntry").is_some() {
                    Some(Mutation::Submit(
                        serde_json::from_value(db["root_id"].clone()).unwrap(),
                    ))
                } else {
                    None
                };
                if let Some(mutation) = mutation {
                    trace.lock().unwrap().push(mutation);
                }
                write_frame(&mut server, &request).await.unwrap();
                let mut drop_reply = false;
                if provision {
                    match delivery.take().unwrap_or_default() {
                        Delivery::Forward => {}
                        Delivery::LoseInstalled => drop_reply = true,
                        Delivery::CancelAfterDispatch {
                            forwarded,
                            cancelled,
                        } => {
                            forwarded.send(()).unwrap();
                            cancelled.await.unwrap();
                            drop_reply = true;
                        }
                    }
                }
                let reply: Value = read_frame(&mut server).await.unwrap().unwrap();
                assert_no_password(&reply);
                if provision {
                    assert!(
                        reply["Response"].get("Installed").is_some(),
                        "daemon did not acknowledge installation"
                    );
                }
                if drop_reply {
                    return;
                }
                write_frame(&mut client, &reply).await.unwrap();
            }
        });
        Ok(Self {
            dir,
            task,
            mutations,
        })
    }

    async fn connect(&self) -> Result<Instance> {
        Instance::connect(format!(
            "unix://{}",
            self.dir.path().join("proxy.sock").display()
        ))
        .await
    }

    fn take_mutations(&self) -> Vec<Mutation> {
        std::mem::take(&mut *self.mutations.lock().unwrap())
    }

    async fn finish(self) {
        timeout(WAIT, self.task)
            .await
            .expect("proxy did not finish")
            .unwrap();
    }
}

fn new_login(name: &str) -> NewAccount {
    NewAccount::with_password(name, LOGIN_PASSWORD)
}

async fn login_on_fresh_connection(
    socket: &Path,
    intent: &ProvisionIntent,
    expected_permission: Permission,
) -> Result<()> {
    // Only public coordinates survive here, not a cached key or an authenticated client.
    let intent: ProvisionIntent =
        serde_json::from_slice(&serde_json::to_vec(intent).unwrap()).unwrap();
    let proxy = Proxy::bind(socket, Delivery::Forward)?;
    let fresh = proxy.connect().await?;
    let session = intent.login(&fresh, LOGIN_PASSWORD).await?;
    assert_eq!(session.login_id(), intent.login_id);
    assert_eq!(session.username(), intent.username);
    assert_eq!(session.account().id(), &intent.root);
    assert_eq!(session.get_default_key()?, intent.key);
    let db = session.account().database();
    assert!(
        !db.snapshot().await?.is_empty(),
        "no Verified frontier after login"
    );
    assert_eq!(db.get_entry(intent.root.clone()).await?.id(), intent.root);
    assert_eq!(db.current_permission().await?, expected_permission);
    remote_conn(&fresh).retire();
    proxy.finish().await;
    Ok(())
}

#[tokio::test]
async fn test_provision_unix_sqlite_round_trip() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("daemon.sock");
    let owner = init(dir.path()).await?;
    // A real Account with an authorized direct key, but no existing local login.
    let existing_key = PrivateKey::generate();
    let mut auth = AuthSettings::new();
    auth.add_key(
        &existing_key.public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )?;
    let existing = Account::create(&owner, existing_key.clone(), "portable", auth).await?;
    let daemon = Daemon::bind(owner.clone(), &socket).await?;
    let proxy = Proxy::bind(&socket, Delivery::Forward)?;
    let client = proxy.connect().await?;
    let mut actor = client.login_account("admin", ADMIN_PASSWORD).await?;
    let actor_key = actor.get_default_key()?;
    let identity = actor.create_identity("provision-owner", &actor_key).await?;
    proxy.take_mutations();
    let admin = actor.admin().await?;

    let prepared = admin.prepare_account(new_login("ordinary-login")).await?;
    let ordinary = prepared.intent().clone();
    assert_eq!(ordinary.kind, ProvisionKind::Ordinary);
    assert_eq!(admin.install_prepared(prepared).await?, ordinary);
    assert_eq!(proxy.take_mutations(), [Mutation::Provision]);

    let prepared = admin
        .prepare_owned_app("notes", &identity, new_login("app-login"))
        .await?;
    let app = prepared.intent().clone();
    assert_eq!(
        app.kind,
        ProvisionKind::Owned {
            alias: "notes".into()
        }
    );
    assert_ne!(app.key, *identity.key_id());
    assert_eq!(admin.install_prepared(prepared).await?, app);
    // The only generic submission is the later link on the administering Account.
    assert_eq!(
        proxy.take_mutations(),
        [
            Mutation::Provision,
            Mutation::Submit(actor.account().id().clone())
        ]
    );
    assert_eq!(
        actor.reference("accounts", "notes").await?,
        Some(app.root.clone())
    );
    // Exercise the delegated read over the socket. Evaluating the full
    // delegation path locally requires the owner's verification engine.
    let delegated = identity.open_account(&app.root).await?;
    let genesis = delegated.database().get_entry(&app.root).await?;
    let path = identity.delegation_key().await?;
    assert_eq!(genesis.auth().key, path);
    let owner_view = eidetica::Database::open(&owner, &app.root).await?.with_key(
        eidetica::DatabaseKey::with_identity(actor.get_signing_key(&actor_key)?, path),
    );
    assert_eq!(owner_view.current_permission().await?, Permission::Admin(0));
    drop((delegated, owner_view));

    let mut roots = owner.backend().all_roots().await?;
    roots.sort();
    let history = owner.backend().get_tree(existing.id()).await?;
    let before = existing.database().snapshot().await?;
    let prepared =
        admin.prepare_account_login(existing.id(), existing_key, new_login("portable-login"))?;
    let registered = prepared.intent().clone();
    assert_eq!(registered.kind, ProvisionKind::Existing);
    assert_eq!(&registered.root, existing.id());
    assert_eq!(admin.install_prepared(prepared).await?, registered);
    assert_eq!(proxy.take_mutations(), [Mutation::Register]);
    let mut roots_after = owner.backend().all_roots().await?;
    roots_after.sort();
    assert_eq!(roots_after, roots);
    assert_eq!(owner.backend().get_tree(existing.id()).await?, history);
    assert_eq!(existing.database().snapshot().await?, before);
    for intent in [&ordinary, &app, &registered] {
        assert_eq!(
            owner
                .backend()
                .get_verification_status(&intent.root)
                .await?,
            VerificationStatus::Verified
        );
    }

    remote_conn(&client).retire();
    proxy.finish().await;
    drop((actor, identity, client, existing, owner));
    daemon.stop().await?;
    let restarted = Daemon::bind(reopen(dir.path()).await?, &socket).await?;
    login_on_fresh_connection(&socket, &ordinary, Permission::Admin(0)).await?;
    login_on_fresh_connection(&socket, &app, Permission::Admin(20)).await?;
    login_on_fresh_connection(&socket, &registered, Permission::Admin(0)).await?;
    restarted.stop().await
}

#[tokio::test]
async fn test_provision_unix_sqlite_lost_ack() -> Result<()> {
    interrupted_install(false).await
}

#[tokio::test]
async fn test_provision_unix_sqlite_cancel_after_dispatch() -> Result<()> {
    interrupted_install(true).await
}

async fn interrupted_install(cancel: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("daemon.sock");
    let daemon = Daemon::bind(init(dir.path()).await?, &socket).await?;
    let (forwarded, dispatched) = oneshot::channel();
    let (cancelled, cancellation) = oneshot::channel();
    let delivery = if cancel {
        Delivery::CancelAfterDispatch {
            forwarded,
            cancelled: cancellation,
        }
    } else {
        Delivery::LoseInstalled
    };
    let proxy = Proxy::bind(&socket, delivery)?;
    let client = proxy.connect().await?;
    let actor = client.login_account("admin", ADMIN_PASSWORD).await?;
    let admin = actor.admin().await?;
    let prepared = admin
        .prepare_account(new_login("interrupted-login"))
        .await?;
    let intent = prepared.intent().clone();
    let mut install = Box::pin(admin.install_prepared(prepared));
    if cancel {
        tokio::select! {
            _ = &mut install => panic!("install settled before its reply was delivered"),
            sent = timeout(WAIT, dispatched) => sent.expect("provision did not reach daemon socket").unwrap(),
        }
        drop(install);
        // The original client cannot certify that the daemon has finished,
        // even while its connection is still open and the reply is withheld.
        let error = timeout(WAIT, client.drain_login_installations())
            .await
            .expect("connected drain did not return")
            .unwrap_err();
        assert!(matches!(&error, Error::Instance(source)
            if matches!(source.as_ref(), InstanceError::OperationNotSupported { .. })));
        cancelled.send(()).unwrap();
    } else {
        let error = timeout(WAIT, install)
            .await
            .expect("lost reply did not settle")
            .unwrap_err();
        assert!(
            error.created_database_id().is_none(),
            "lost reply is not a known commit"
        );
        assert!(matches!(&error, Error::Account(source)
            if matches!(source.as_ref(), AccountError::ProvisionOutcomeUnknown { intent: retained }
                if retained.as_ref() == &intent)));
    }
    assert_eq!(proxy.take_mutations(), [Mutation::Provision]);
    proxy.finish().await;
    drop((actor, client));
    daemon.stop().await?;

    // The proxy independently observed Installed. Reopen exclusively before
    // reconciliation; neither this test nor the SDK should replay the request.
    let owner = reopen(dir.path()).await?;
    assert_eq!(
        owner
            .backend()
            .get_verification_status(&intent.root)
            .await?,
        VerificationStatus::Verified
    );
    let restarted = Daemon::bind(owner, &socket).await?;
    login_on_fresh_connection(&socket, &intent, Permission::Admin(0)).await?;
    restarted.stop().await
}
