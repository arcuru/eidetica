use std::{os::unix::fs::PermissionsExt, path::PathBuf, process::Stdio, time::Duration};

use eidetica::Instance;
use tokio::process::{Child, Command};

pub struct Installation {
    pub directory: tempfile::TempDir,
    pub native: PathBuf,
    binary: PathBuf,
}

impl Installation {
    pub async fn new(binary: impl Into<PathBuf>, account_args: &[&str]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let this = Self {
            native: directory.path().join("service.sock"),
            directory,
            binary: binary.into(),
        };
        let completed = this
            .command()
            .arg("init")
            .args(account_args)
            .output()
            .await
            .unwrap();
        assert!(
            completed.status.success(),
            "daemon init failed: {}",
            String::from_utf8_lossy(&completed.stderr)
        );
        this
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.binary);
        cmd.arg("daemon")
            .env("EIDETICA_BACKEND", "sqlite")
            .env("EIDETICA_DATA_DIR", self.directory.path().join("data"))
            .env("EIDETICA_CACHE_BACKEND", "inmemory")
            .env("EIDETICA_CACHE_DIR", self.directory.path().join("cache"))
            .env("EIDETICA_SOCKET", &self.native)
            .env_remove("EIDETICA_DEVICE_KEY_DIR")
            .env_remove("EIDETICA_DASHBOARD")
            .env_remove("EIDETICA_HTTP_SYNC_BIND")
            .env_remove("EIDETICA_SYNC_TICKETS")
            .kill_on_drop(true);
        cmd
    }

    pub async fn start(&self, args: &[&str]) -> Child {
        let log = std::fs::File::create(self.directory.path().join("daemon.log")).unwrap();
        let mut child = self
            .command()
            .args(args)
            .stdout(log.try_clone().unwrap())
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                self.assert_running(&mut child);
                if self
                    .log()
                    .lines()
                    .any(|line| line.starts_with("Eidetica daemon listening on "))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("daemon readiness timed out: {}", self.log()));
        child
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("daemon.log")).unwrap()
    }

    pub fn assert_running(&self, child: &mut Child) {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("daemon exited {status}: {}", self.log());
        }
    }

    pub async fn connect(&self) -> Instance {
        Instance::connect(format!("unix://{}", self.native.display()))
            .await
            .unwrap()
    }
}
