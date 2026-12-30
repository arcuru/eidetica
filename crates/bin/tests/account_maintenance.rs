//! Exercise offline maintenance and ordinary login against a restarted daemon.
#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::Output,
    time::Duration,
};

use eidetica::{Instance, NewAccount, backend::database::SqlxBackend, crdt::Doc};
use serde_json::{Value, json};
use tokio::process::{Child, Command};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(
        std::env::var_os("NEXTEST_BIN_EXE_eidetica")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_eidetica").into()),
    );
    cmd.env("EIDETICA_BACKEND", "sqlite")
        .env("EIDETICA_DATA_DIR", dir)
        .env("EIDETICA_CACHE_BACKEND", "inmemory")
        .env_remove("EIDETICA_DEVICE_KEY_DIR")
        .env_remove("EIDETICA_SYNC_TICKETS")
        .env_remove("EIDETICA_DASHBOARD")
        .kill_on_drop(true);
    cmd
}

async fn run(command: &mut Command) -> Output {
    tokio::time::timeout(Duration::from_secs(30), command.output())
        .await
        .expect("CLI did not exit")
        .unwrap()
}

fn ok(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn refused(output: Output, message: &str) {
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

struct Fixture<'a> {
    dir: &'a Path,
}

impl Fixture<'_> {
    fn credential(&self, name: &str, synthetic: &str) {
        let path = self.dir.join(name);
        fs::write(&path, format!("{synthetic}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn account(&self, username: &str, file: &str) -> Command {
        let mut cmd = cli(self.dir);
        cmd.args(["account", "--username", username, "--password-file"])
            .arg(self.dir.join(file));
        cmd
    }

    async fn inventory(&self, username: &str, file: &str) -> Value {
        serde_json::from_slice(&ok(run(self
            .account(username, file)
            .args(["inventory", "--json"]))
        .await))
        .unwrap()
    }

    async fn start(&self) -> (Child, Instance) {
        let socket = self.dir.join("daemon.sock");
        let url = format!("unix://{}", socket.display());
        let mut child = cli(self.dir)
            .args(["daemon", "--socket"])
            .arg(&socket)
            .spawn()
            .unwrap();
        let remote = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "daemon exited before accepting connections"
                );
                if socket.exists()
                    && let Ok(instance) = Instance::connect(&url).await
                {
                    break instance;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("daemon did not accept connections");
        (child, remote)
    }
}

#[tokio::test]
async fn simultaneous_admin_demotions_keep_one_replacement() -> eidetica::Result<()> {
    use eidetica::backend::database::InMemory;

    let (instance, first) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("first"))
            .await?;
    let first_admin = first.admin().await?;
    first_admin
        .create_account(NewAccount::passwordless("second"))
        .await?;
    first_admin.grant_login_admin("second").await?;
    let second = instance.login_account("second", "").await?;
    let second_admin = second.admin().await?;

    let (first_revoke, second_revoke) = tokio::join!(
        first_admin.revoke_login_admin("second"),
        second_admin.revoke_login_admin("first"),
    );
    assert_ne!(first_revoke.is_ok(), second_revoke.is_ok());
    let (winner, loser) = if first_revoke.is_ok() {
        (&first, &second)
    } else {
        (&second, &first)
    };
    let inventory = winner.admin().await?.login_inventory().await?;
    assert_eq!(
        inventory.users_admins,
        vec![winner.get_default_key()?.to_string()]
    );
    assert_eq!(inventory.databases_admins, inventory.users_admins);
    assert!(loser.admin().await.is_err());
    Ok(())
}

#[tokio::test]
async fn offline_account_maintenance_preserves_login_and_tracked_root() -> eidetica::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let f = Fixture { dir };
    f.credential("current", "disposable old password");
    f.credential("replacement", "disposable replacement password");
    f.credential("new", "disposable new password");
    symlink(dir.join("current"), dir.join("linked"))?;

    refused(
        run(f.account("owner", "current").arg("inventory")).await,
        "SQLite database file does not exist",
    );
    let path = dir.join("eidetica.db");
    assert!(!path.exists());
    fs::write(&path, [])?;
    refused(
        run(f.account("owner", "current").arg("inventory")).await,
        "NotInitialized",
    );
    assert_eq!(fs::metadata(&path)?.len(), 0, "empty image was modified");
    refused(
        run(f
            .account("owner", "current")
            .args(["--backend", "inmemory", "inventory"]))
        .await,
        "requires exclusive persistent storage",
    );

    let backend =
        SqlxBackend::open_sqlite_with_memory_cache(&dir.join("eidetica.db"), Default::default())
            .await?;
    let (instance, mut owner) = Instance::create_backend(
        Box::new(backend),
        NewAccount::with_password("owner", "disposable old password"),
    )
    .await?;
    let owner_key = owner.get_default_key()?;
    let owner_root = owner.account().id().clone();
    let owner_id = owner.login_id().to_owned();
    let agent_key = owner.add_private_key(Some("agent key")).await?;
    let agent = owner.create_database(Doc::new(), &agent_key).await?;
    let agent_root = agent.root_id().clone();
    owner
        .set_reference("agents", "example", &agent_root)
        .await?;
    let retained = owner.admin().await?;
    retained
        .create_account(NewAccount::with_password(
            "replacement",
            "disposable replacement password",
        ))
        .await?;
    let replacement = instance
        .login_account("replacement", "disposable replacement password")
        .await?;
    let replacement_key = replacement.get_default_key()?;
    assert!(replacement.admin().await.is_err());
    assert!(retained.revoke_login_admin("owner").await.is_err());
    assert_eq!(
        retained.login_inventory().await?.users_admins,
        vec![owner_key.to_string()]
    );
    assert_eq!(
        retained.login_inventory().await?.databases_admins,
        vec![owner_key.to_string()]
    );
    retained.grant_login_admin("replacement").await?;
    replacement
        .admin()
        .await?
        .revoke_login_admin("owner")
        .await?;
    assert!(owner.admin().await.is_err());
    assert!(retained.list_accounts().await.is_err());
    assert!(retained.login_inventory().await.is_err());
    assert!(
        retained
            .create_account(NewAccount::passwordless("denied"))
            .await
            .is_err()
    );
    assert!(retained.grant_login_admin("owner").await.is_err());
    assert!(retained.grant_instance_admin(&owner_key).await.is_err());
    assert_eq!(
        owner
            .open_reference("agents", "example")
            .await?
            .unwrap()
            .root_id(),
        &agent_root
    );
    drop((replacement, owner, agent, instance));

    let (mut daemon, remote) = f.start().await;
    assert!(
        remote
            .login_account("owner", "disposable old password")
            .await?
            .admin()
            .await
            .is_err()
    );
    refused(
        run(f.account("replacement", "replacement").arg("inventory")).await,
        "StorageAlreadyOwned",
    );
    drop(remote);
    daemon.kill().await?;

    let inventory = f.inventory("replacement", "replacement").await;
    assert_eq!(
        inventory["users_admins"],
        json!([replacement_key.to_string()])
    );
    assert_eq!(inventory["databases_admins"], inventory["users_admins"]);
    assert_eq!(
        inventory["logins"][0],
        json!({"username":"owner", "login_id":owner_id,"account_id":owner_root,"login_key":owner_key,"status":"Active"})
    );
    ok(run(f
        .account("replacement", "replacement")
        .args(["grant-admin", "owner"]))
    .await);
    let promoted = f.inventory("owner", "current").await;
    let mut both = vec![owner_key.to_string(), replacement_key.to_string()];
    both.sort_unstable();
    assert_eq!(promoted["users_admins"], json!(both));
    assert_eq!(promoted["databases_admins"], promoted["users_admins"]);
    for _ in 0..2 {
        ok(run(f
            .account("replacement", "replacement")
            .args(["revoke-admin", "owner"]))
        .await);
    }
    assert_eq!(f.inventory("replacement", "replacement").await, inventory);
    assert!(
        !run(f.account("replacement", "linked").arg("inventory"))
            .await
            .status
            .success()
    );
    for wrong in ["new", "linked"] {
        assert!(
            !run(f
                .account("owner", wrong)
                .args(["change-password", "--new-password-file"])
                .arg(dir.join("new")))
            .await
            .status
            .success()
        );
    }
    ok(run(f
        .account("owner", "current")
        .args(["change-password", "--new-password-file"])
        .arg(dir.join("new")))
    .await);
    assert_eq!(f.inventory("replacement", "replacement").await, inventory);

    let old_key = owner_key.to_string();
    let mut stage = f.account("owner", "new");
    let output = ok(run(stage.args(["stage-key-rotation", "--old-key", &old_key])).await);
    let new_key = std::str::from_utf8(&output).unwrap().trim();
    assert_ne!(new_key, old_key);
    assert_eq!(ok(run(&mut stage).await), output);
    refused(
        run(f.account("owner", "new").args([
            "finish-key-rotation",
            "--old-key",
            &old_key,
            "--new-key",
            &replacement_key.to_string(),
        ]))
        .await,
        "LoginRotationMismatch",
    );
    let mut finish = f.account("owner", "new");
    finish.args([
        "finish-key-rotation",
        "--old-key",
        &old_key,
        "--new-key",
        new_key,
    ]);
    ok(run(&mut finish).await);
    ok(run(&mut finish).await);
    let rotated = f.inventory("replacement", "replacement").await;
    assert_eq!(rotated["logins"][0]["login_key"], json!(new_key));
    assert_eq!(rotated["users_admins"], inventory["users_admins"]);
    assert_eq!(rotated["databases_admins"], inventory["databases_admins"]);

    let (mut daemon, remote) = f.start().await;
    assert!(
        remote
            .login_account("owner", "disposable old password")
            .await
            .is_err()
    );
    let owner = remote
        .login_account("owner", "disposable new password")
        .await?;
    assert!(owner.admin().await.is_err());
    assert_eq!(owner.login_id(), owner_id);
    assert_eq!(owner.account().id(), &owner_root);
    assert_eq!(owner.get_default_key()?.to_string(), new_key);
    assert_eq!(
        owner
            .open_reference("agents", "example")
            .await?
            .unwrap()
            .root_id(),
        &agent_root
    );
    assert_eq!(
        remote
            .login_account("replacement", "disposable replacement password")
            .await?
            .admin()
            .await?
            .list_accounts()
            .await?
            .len(),
        2
    );
    daemon.kill().await?;
    Ok(())
}
