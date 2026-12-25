//! Process-boundary coverage. The same test can use the Nix-installed pair.
#![cfg(unix)]

use std::{
    ffi::OsString,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use eidetica::{
    Database, ID, Instance, NewAccount, Store,
    auth::{AuthKey, AuthSettings, Permission, types::PermissionBounds},
    crdt::{Doc, Lww},
    store::{CrdtTable, PasswordStore, Table},
};
use reqwest::{Client, Response, StatusCode};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
};

const ALICE: &str = "alice disposable password";
const BOB: &str = "bob disposable password";

fn daemon_binary() -> PathBuf {
    if let Some(path) = std::env::var_os("EIDETICA_TEST_DAEMON") {
        return path.into();
    }
    // Cargo and nextest place workspace binaries in the same directory, also
    // when nextest relocates them from an archive. Only this package's own
    // binary path is exported to the test.
    let daemon = Path::new(&dashboard_binary()).with_file_name("eidetica");
    assert!(
        daemon.is_file(),
        "daemon binary missing at {}; run workspace tests or set EIDETICA_TEST_DAEMON",
        daemon.display()
    );
    daemon
}

fn dashboard_binary() -> OsString {
    std::env::var_os("EIDETICA_TEST_DASHBOARD")
        .or_else(|| std::env::var_os("NEXTEST_BIN_EXE_eidetica-dashboard"))
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_eidetica-dashboard").into())
}

struct Installation {
    directory: tempfile::TempDir,
    native: PathBuf,
}

impl Installation {
    async fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let this = Self {
            native: directory.path().join("service.sock"),
            directory,
        };
        let completed = this
            .command()
            .args(["daemon", "init", "--username", "alice", "--password", ALICE])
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

    async fn seed_disabled_login(&self) {
        let path = self.directory.path().join("data/eidetica.db");
        let instance = Instance::connect(format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        let alice = instance.login_account("alice", ALICE).await.unwrap();
        alice
            .admin()
            .await
            .unwrap()
            .create_account(NewAccount::with_password("disabled", BOB))
            .await
            .unwrap();
        assert!(instance.login_account("disabled", BOB).await.is_ok());
        // Set up an ordinary disabled login while the daemon is stopped. This
        // fixture mutates only the disposable installation's native record.
        let engine = instance.backend().local_engine().unwrap();
        let name = "login:disabled";
        let original = engine.local_account_record(name).await.unwrap().unwrap();
        let mut record: serde_json::Value = serde_json::from_slice(&original).unwrap();
        record["info"]["status"] = "Disabled".into();
        let replacement = serde_json::to_vec(&record).unwrap();
        assert!(
            engine
                .compare_exchange_local_account_record(name, Some(&original), &replacement)
                .await
                .unwrap()
        );
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(daemon_binary());
        cmd.env("EIDETICA_BACKEND", "sqlite")
            .env("EIDETICA_DATA_DIR", self.directory.path().join("data"))
            .env("EIDETICA_CACHE_BACKEND", "inmemory")
            .env("EIDETICA_CACHE_DIR", self.directory.path().join("cache"))
            .env("EIDETICA_SOCKET", &self.native)
            .env_remove("EIDETICA_DEVICE_KEY_DIR")
            .env_remove("EIDETICA_SYNC_TICKETS")
            .kill_on_drop(true);
        cmd
    }

    async fn start(&self) -> Child {
        let mut child = self
            .command()
            .arg("daemon")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        ready(&mut child, "Eidetica daemon listening on ").await;
        child
    }

    async fn connect(&self) -> Instance {
        Instance::connect(format!("unix://{}", self.native.display()))
            .await
            .unwrap()
    }

    async fn headless_write(&self, value: &str) -> ID {
        let instance = self.connect().await;
        let mut alice = instance.login_account("alice", ALICE).await.unwrap();
        let mut settings = Doc::new();
        settings.set("name", value);
        let key = alice.get_default_key().unwrap();
        let db = alice.create_database(settings, &key).await.unwrap();
        assert_eq!(db.get_name().await.unwrap(), value);
        db.root_id().clone()
    }
}

async fn ready(child: &mut Child, prefix: &str) -> String {
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let found = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(line) = output.next_line().await.unwrap() {
            if let Some(rest) = line.strip_prefix(prefix) {
                return rest.to_owned();
            }
        }
        panic!("process exited before printing {prefix}");
    })
    .await
    .expect("process readiness timed out");
    // Drain remaining output; closing the pipe could otherwise kill a
    // correct process the next time it writes a diagnostic.
    tokio::spawn(async move { while output.next_line().await.is_ok_and(|line| line.is_some()) {} });
    found
}

async fn start_gui(socket: &Path) -> (Child, Browser) {
    let mut child = Command::new(dashboard_binary())
        .arg("--socket")
        .arg(socket)
        .args(["--port", "0"])
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let base = ready(&mut child, "Dashboard listening on ").await;
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    (child, Browser { client, base })
}

struct Browser {
    client: Client,
    base: String,
}

impl Browser {
    async fn get(&self, path: &str, jar: &str) -> Response {
        self.client
            .get(format!("{}{path}", self.base))
            .header("Cookie", jar)
            .send()
            .await
            .unwrap()
    }

    async fn post(&self, path: &str, jar: &str, fields: &[(&str, &str)]) -> Response {
        self.client
            .post(format!("{}{path}", self.base))
            .header("Cookie", jar)
            .header("Origin", &self.base)
            .form(fields)
            .send()
            .await
            .unwrap()
    }

    async fn login(&self, username: &str, password: &str) -> String {
        let start = self.get("/login", "").await;
        assert_eq!(start.status(), StatusCode::OK);
        assert_eq!(start.headers()["referrer-policy"], "same-origin");
        let intent = cookie(&start);
        let start = start.text().await.unwrap();
        let response = self
            .post(
                "/login",
                &intent,
                &[
                    ("username", username),
                    ("password", password),
                    ("generation", generation(&start)),
                ],
            )
            .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "login rejected");
        assert_eq!(response.headers()["location"], "/dashboard");
        let headers = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            headers.contains("samesite=strict")
                && headers.contains("httponly")
                && !headers.contains("; secure")
        );
        let session = cookie(&response);
        assert_ne!(intent, session);
        session
    }

    async fn page(&self, path: &str, jar: &str) -> String {
        let response = self.get(path, jar).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert_eq!(response.headers()["referrer-policy"], "same-origin");
        response.text().await.unwrap()
    }
}

fn cookie(response: &Response) -> String {
    response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn href(page: &str, label: &str) -> String {
    let (before, _) = page.split_once(&format!(">{label}</a>")).expect(label);
    before
        .rsplit_once("href=\"")
        .unwrap()
        .1
        .strip_suffix('"')
        .unwrap()
        .replace("&amp;", "&")
}

fn identity_url(page: &str, name: &str) -> String {
    let (before, _) = page.split_once(&format!(">{name} (")).expect(name);
    let selected = before
        .rsplit_once("<option value=\"")
        .unwrap()
        .1
        .strip_suffix('"')
        .unwrap()
        .replace("&quot;", "\"");
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("identity", &selected)
        .finish();
    format!("/dashboard/accounts?{query}")
}

fn generation(page: &str) -> &str {
    page.split_once("name=\"generation\" value=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_packaged_login_browsing_and_restarts() {
    let installation = Installation::new().await;
    installation.seed_disabled_login().await;
    let mut daemon = installation.start().await;
    let alice_db = installation.headless_write("Alice only database").await;
    let instance = installation.connect().await;
    let mut alice = instance.login_account("alice", ALICE).await.unwrap();
    let owner_key = alice.add_private_key(None).await.unwrap();
    let identity = alice.create_identity("owner", &owner_key).await.unwrap();
    let other_key = alice.add_private_key(None).await.unwrap();
    alice.create_identity("other", &other_key).await.unwrap();
    let admin = alice.admin().await.unwrap();
    let app_root = admin
        .provision_owned_app("Notes", &identity, NewAccount::passwordless("notes"))
        .await
        .unwrap();
    admin
        .create_account(NewAccount::with_password("bob", BOB))
        .await
        .unwrap();
    let bob_conn = installation.connect().await;
    let mut bob = bob_conn.login_account("bob", BOB).await.unwrap();
    let bob_key = bob.get_default_key().unwrap();
    let mut settings = Doc::new();
    settings.set("name", "Bob only database");
    let bob_db = bob.create_database(settings, &bob_key).await.unwrap();
    // A foreign login may hold public locators. It still cannot borrow the
    // selected Identity or see any linked data through a saved URL.
    bob.set_reference("accounts", "Notes", &app_root)
        .await
        .unwrap();

    let nested_root = admin
        .provision_owned_app("Nested", &identity, NewAccount::passwordless("nested"))
        .await
        .unwrap();
    assert!(alice.remove_reference("accounts", "Nested").await.unwrap());
    let app_conn = installation.connect().await;
    let app = app_conn.login_account("notes", "").await.unwrap();
    app.set_reference("accounts", "Nested", &nested_root)
        .await
        .unwrap();
    app.set_reference("data", "Missing", &ID::from_bytes("missing target"))
        .await
        .unwrap();
    for (name, payload) in [
        ("Shared", "<standalone-visible>"),
        ("Direct", "DIRECT_SECRET"),
        ("Private", "PRIVATE_SECRET"),
        ("Legacy", "LEGACY_SECRET"),
    ] {
        let key = app
            .get_signing_key(&app.get_default_key().unwrap())
            .unwrap();
        let mut auth = AuthSettings::new();
        auth.add_key(
            &key.public_key(),
            AuthKey::active(None, Permission::Admin(0)),
        )
        .unwrap();
        if matches!(name, "Shared" | "Legacy") {
            auth.add_delegated_tree(
                identity
                    .as_delegation(PermissionBounds::default())
                    .await
                    .unwrap(),
            )
            .unwrap();
        } else if name == "Direct" {
            auth.add_key(&owner_key, AuthKey::active(None, Permission::Read))
                .unwrap();
        }
        let mut settings = Doc::new();
        settings.set("name", name);
        settings.set("auth", auth.as_doc().clone());
        if name == "Legacy" {
            settings.set("type", "user");
        }
        let db = Database::create(&app_conn, key, settings).await.unwrap();
        let tx = db.new_transaction().await.unwrap();
        let rows = tx.get_store::<Table<String>>("rows").await.unwrap();
        rows.set("00", payload.to_owned()).await.unwrap();
        if name == "Shared" {
            rows.set("01", "OVERSIZE_MARKER".repeat(300)).await.unwrap();
            for row in 2..=10 {
                rows.set(format!("{row:02}"), format!("ROW_{row:02}"))
                    .await
                    .unwrap();
            }
            CrdtTable::<Lww<String>>::open(&tx, "team.notes")
                .await
                .unwrap()
                .apply("row", Lww::Set("STRUCTURED_MARKER".into()))
                .await
                .unwrap();
            let mut sealed = tx
                .get_store::<PasswordStore<Table<String>>>("sealed")
                .await
                .unwrap();
            sealed
                .initialize(
                    "disposable store password",
                    Table::<String>::default_config(),
                )
                .await
                .unwrap();
            sealed
                .inner()
                .await
                .unwrap()
                .set("row", "ENCRYPTED_MARKER".to_owned())
                .await
                .unwrap();
            tx.get_store::<Table<String>>("_internal")
                .await
                .unwrap()
                .set("secret", "INTERNAL_MARKER".to_owned())
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        if name == "Legacy" {
            // The chosen Identity can open this database; the browser must still deny it.
            let legacy = identity.open_database(db.root_id()).await.unwrap();
            assert_eq!(legacy.get_name().await.unwrap(), name);
        }
        app.set_reference("data", name, db.root_id()).await.unwrap();
    }

    let (mut gui, browser) = start_gui(&installation.native).await;
    assert_eq!(browser.get("/health", "").await.status(), StatusCode::OK);
    let port = reqwest::Url::parse(&browser.base).unwrap().port().unwrap();
    // The companion's bind failure must not affect the existing daemon.
    let failed_gui = Command::new(dashboard_binary())
        .arg("--socket")
        .arg(&installation.native)
        .args(["--port", &port.to_string()])
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(!failed_gui.status.success());
    assert_eq!(
        browser.post("/api/v0", "", &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        browser.get("/dashboard", "").await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        browser
            .client
            .get(format!("{}/login", browser.base))
            .header("Host", "other.test")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let login_error = installation
        .connect()
        .await
        .login_account("disabled", BOB)
        .await
        .expect_err("the ordinary daemon must refuse the disabled login");
    // The ordinary client preserves this server error's module/kind in an IO
    // error; it does not reconstruct the AccountError variant.
    assert!(
        login_error
            .to_string()
            .contains("[account::AccountDisabled]")
    );
    for (name, password) in [("alice", "wrong"), ("disabled", BOB)] {
        let login = browser.get("/login", "").await;
        let intent = cookie(&login);
        let page = login.text().await.unwrap();
        let failure = browser
            .post(
                "/login",
                &intent,
                &[
                    ("username", name),
                    ("password", password),
                    ("generation", generation(&page)),
                ],
            )
            .await;
        assert_eq!(failure.status(), StatusCode::OK);
        let fresh_intent = cookie(&failure);
        assert!(failure.text().await.unwrap().contains("Sign-in failed"));
        assert_eq!(
            browser.get("/dashboard", &fresh_intent).await.status(),
            StatusCode::SEE_OTHER
        );
    }
    let (a, b, another_a) = tokio::join!(
        browser.login("alice", ALICE),
        browser.login("bob", BOB),
        browser.login("alice", ALICE)
    );
    let (a_page, b_page) = tokio::join!(
        browser.page("/dashboard", &a),
        browser.page("/dashboard", &b)
    );
    assert!(a_page.contains("Alice only database") && !a_page.contains("Bob only database"));
    assert!(b_page.contains("Bob only database") && !b_page.contains("Alice only database"));
    assert_eq!(
        browser
            .post(
                "/login",
                &a,
                &[
                    ("username", "bob"),
                    ("password", BOB),
                    ("generation", generation(&a_page))
                ]
            )
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    let detail = format!("/dashboard/database?id={alice_db}");
    let observed = browser.page(&detail, &a).await;
    assert!(observed.contains("Verified tips on this daemon"));
    assert!(observed.contains("<span class=\"value\">1</span>"));
    assert_eq!(
        browser.get(&detail, &b).await.status(),
        StatusCode::NOT_FOUND
    );
    let prefs = [
        ("generation", generation(&a_page)),
        ("id", &bob_db.root_id().to_string()),
        ("enabled", "true"),
        ("sync_on_commit", "false"),
        ("interval_seconds", "29"),
    ];
    assert_eq!(
        browser
            .post("/dashboard/database/sync", &b, &prefs)
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let alice_id = alice_db.to_string();
    let mut foreign = prefs;
    foreign[0].1 = generation(&b_page);
    foreign[1].1 = &alice_id;
    assert_eq!(
        browser
            .post("/dashboard/database/sync", &b, &foreign)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let mut valid = prefs;
    valid[0].1 = generation(&b_page);
    let before = bob.database(bob_db.root_id()).await.unwrap().sync_settings;
    for (field, bad) in [
        ("enabled", "on"),
        ("sync_on_commit", "yes"),
        ("interval_seconds", "0"),
        ("interval_seconds", "-1"),
        ("interval_seconds", "1.5"),
        ("interval_seconds", "abc"),
        ("interval_seconds", "18446744073709551615"),
        ("interval_seconds", "18446744073709551616"),
    ] {
        let invalid = valid.map(|(name, value)| (name, if name == field { bad } else { value }));
        let response = browser.post("/dashboard/database/sync", &b, &invalid).await;
        assert!(
            response.status().is_client_error(),
            "accepted {field}={bad}"
        );
    }
    for field in ["id", "enabled", "sync_on_commit", "interval_seconds"] {
        let invalid: Vec<_> = valid
            .into_iter()
            .filter(|(name, _)| *name != field)
            .collect();
        let response = browser.post("/dashboard/database/sync", &b, &invalid).await;
        assert!(
            response.status().is_client_error(),
            "accepted missing {field}"
        );
    }
    assert_eq!(
        bob.database(bob_db.root_id()).await.unwrap().sync_settings,
        before
    );
    assert_eq!(
        browser
            .post("/dashboard/database/sync", &b, &valid)
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        bob.database(bob_db.root_id())
            .await
            .unwrap()
            .sync_settings
            .interval_seconds,
        Some(29)
    );

    let landing = browser
        .page(&href(&a_page, "Browse linked Accounts"), &a)
        .await;
    assert!(landing.contains("none selected"));
    assert!(!landing.contains(">Notes</a>"));
    let owner_landing = identity_url(&landing, "owner");
    let linked = href(&browser.page(&owner_landing, &a).await, "Notes");
    let page = browser.page(&linked, &a).await;
    assert!(page.contains("Acting Identity") && page.contains("Viewed Account"));
    assert_eq!(
        browser.get(&linked, &b).await.status(),
        StatusCode::NOT_FOUND
    );
    let wrong_landing = browser.page(&identity_url(&landing, "other"), &a).await;
    assert!(wrong_landing.contains("Acting Identity:</strong> other"));
    let wrong_denial = browser.get(&href(&wrong_landing, "Notes"), &a).await;
    assert_eq!(wrong_denial.status(), StatusCode::NOT_FOUND);
    let wrong_denial = wrong_denial.text().await.unwrap();
    assert!(wrong_denial.contains("Target inaccessible or unavailable."));
    assert!(!wrong_denial.contains("Nested"));

    let nested = browser.page(&href(&page, "Nested"), &a).await;
    assert!(nested.contains("Viewed Account:</strong> Nested"));
    assert_eq!(href(&nested, "Back"), linked);
    assert!(
        browser
            .page(&linked, &a)
            .await
            .contains("Viewed Account:</strong> Notes")
    );

    let shared = browser.page(&href(&page, "Shared"), &a).await;
    assert!(shared.contains("&lt;standalone-visible&gt;"));
    assert!(!shared.contains("<standalone-visible>"));
    assert_eq!(shared.matches("<tr><td>").count(), 10);
    assert!(shared.contains("Showing the first 10 rows only."));
    assert!(shared.contains("Value too large to preview"));
    for hidden in ["ROW_10", "OVERSIZE_MARKER", "INTERNAL_MARKER", "_internal"] {
        assert!(!shared.contains(hidden), "leaked {hidden}");
    }
    for (name, payload) in [
        ("sealed", "ENCRYPTED_MARKER"),
        ("team.notes", "STRUCTURED_MARKER"),
    ] {
        let response = browser.get(&href(&shared, name), &a).await;
        assert_eq!(response.status(), StatusCode::OK, "{name}");
        let unsupported = response.text().await.unwrap();
        assert!(unsupported.contains(&format!("<h3>{name}</h3>")));
        assert!(unsupported.contains("This store type does not have a preview."));
        assert!(!unsupported.contains("<table>") && !unsupported.contains(payload));
    }

    let missing = browser.get(&href(&page, "Missing"), &a).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let missing = missing.text().await.unwrap();
    assert!(missing.contains("Target inaccessible or unavailable."));
    for name in ["Direct", "Private", "Legacy"] {
        let denied = browser.get(&href(&page, name), &a).await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND, "{name}");
        assert_eq!(denied.text().await.unwrap(), missing, "{name}");
    }

    // The new target is accessible, but a saved URL pins the original root.
    alice
        .set_reference("accounts", "Notes", &nested_root)
        .await
        .unwrap();
    assert_eq!(
        browser.get(&linked, &a).await.status(),
        StatusCode::NOT_FOUND
    );
    let updated = browser.page(&owner_landing, &a).await;
    assert!(
        browser
            .page(&href(&updated, "Notes"), &a)
            .await
            .contains("Viewed Account:</strong> Nested")
    );

    assert_eq!(
        browser
            .post("/logout", &a, &[("generation", generation(&a_page))])
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        browser.get(&detail, &a).await.status(),
        StatusCode::SEE_OTHER
    );
    assert!(
        browser
            .page(&detail, &another_a)
            .await
            .contains("Alice only database")
    );
    let a2 = browser.login("alice", ALICE).await;
    assert_eq!(
        browser
            .post("/logout", &a2, &[("generation", generation(&a_page))])
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(
        browser
            .page(&detail, &a2)
            .await
            .contains("Alice only database")
    );

    daemon.kill().await.unwrap();
    assert_eq!(
        browser.get("/health", "").await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let mut daemon = installation.start().await;
    assert_eq!(
        browser.get(&detail, &a2).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        browser.get("/dashboard", &b).await.status(),
        StatusCode::SEE_OTHER
    );
    let new = browser.login("alice", ALICE).await;
    assert!(
        browser
            .page(&detail, &new)
            .await
            .contains("Alice only database")
    );
    gui.kill().await.unwrap();
    assert!(daemon.try_wait().unwrap().is_none());
    assert!(
        browser
            .client
            .get(format!("{}/health", browser.base))
            .send()
            .await
            .is_err()
    );
    installation.headless_write("Write after GUI exit").await;
    let (mut gui, browser) = start_gui(&installation.native).await;
    assert_eq!(
        browser.get(&detail, &new).await.status(),
        StatusCode::SEE_OTHER
    );
    let latest = browser.login("alice", ALICE).await;
    assert!(
        browser
            .page("/dashboard", &latest)
            .await
            .contains("Write after GUI exit")
    );
    gui.kill().await.unwrap();
    daemon.kill().await.unwrap();
}

#[tokio::test]
async fn packaged_bare_cli_serves_peer_sync_but_not_the_web_ui() {
    use eidetica::{
        auth::crypto::{PublicKey, generate_challenge, verify_challenge_response},
        sync::protocol::{HandshakeRequest, PROTOCOL_VERSION, SyncRequest, SyncResponse},
    };

    let installation = Installation::new().await;
    let removed_flag = installation
        .command()
        .args(["daemon", "--dashboard"])
        .output()
        .await
        .unwrap();
    assert_eq!(removed_flag.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&removed_flag.stderr).contains("unexpected argument '--dashboard'")
    );

    let mut server = installation
        .command()
        .env("EIDETICA_HOST", "127.0.0.1")
        .env("EIDETICA_PORT", "0")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let base = ready(&mut server, "HTTP sync listening on ").await;
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let health = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health.json::<serde_json::Value>().await.unwrap()["backend"],
        "sqlite"
    );
    for path in ["/", "/login", "/dashboard", "/stats"] {
        let page = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(page.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let key = PublicKey::random();
    let challenge = generate_challenge();
    let request = SyncRequest::Handshake(HandshakeRequest {
        device_id: key.clone(),
        public_key: key,
        display_name: None,
        protocol_version: PROTOCOL_VERSION,
        challenge: challenge.clone(),
        listen_addresses: Vec::new(),
    });
    let response = client
        .post(format!("{base}/api/v0"))
        .json(&request)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<SyncResponse>()
        .await
        .unwrap();
    let SyncResponse::Handshake(response) = response else {
        panic!("expected a peer handshake, got {response:?}");
    };
    verify_challenge_response(
        &challenge,
        &response.challenge_response,
        &response.public_key,
    )
    .unwrap();
    server.kill().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_logout_does_not_wait_for_its_in_flight_ticket() {
    use eidetica::{
        backend::database::InMemory,
        service::ServiceServer,
        sync::{Address, DatabaseTicket, transports::http::HttpTransport},
    };
    let (instance, owner) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::with_password("alice", ALICE),
    )
    .await
    .unwrap();
    instance.enable_sync().await.unwrap();
    instance
        .sync()
        .unwrap()
        .register_transport("http", HttpTransport::builder())
        .await
        .unwrap();
    owner
        .admin()
        .await
        .unwrap()
        .create_account(NewAccount::with_password("bob", BOB))
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("service.sock");
    let service = ServiceServer::bind(instance.clone(), &path).await.unwrap();
    let (stop, rx) = tokio::sync::watch::channel(());
    let server = tokio::spawn(service.run(rx));
    let (mut gui, browser) = start_gui(&path).await;
    let (alice, bob) = tokio::join!(browser.login("alice", ALICE), browser.login("bob", BOB));
    let a_page = browser.page("/dashboard", &alice).await;
    // A disposable peer accepts the route probe but withholds its reply.
    // The accept below is a positive control that the daemon received the request.
    let gate = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = ID::from_bytes("untransferred database");
    let ticket = DatabaseTicket::with_addresses(
        root.clone(),
        vec![Address::http(gate.local_addr().unwrap().to_string())],
    )
    .to_string();
    let fields = [
        ("generation", generation(&a_page)),
        ("ticket", &ticket),
        ("permission", "read"),
    ];
    let pending = browser.post("/dashboard/track", &alice, &fields);
    tokio::pin!(pending);
    let waiting_peer = tokio::select! {
        peer = tokio::time::timeout(Duration::from_secs(10), gate.accept()) => peer.unwrap().unwrap().0,
        _ = &mut pending => panic!("ticket did not reach the waiting peer"),
    };
    let b_page = browser.page("/dashboard", &bob).await;
    assert!(b_page.contains("<span class=\"value\">bob</span>"));
    let logged_out = tokio::time::timeout(
        Duration::from_secs(5),
        browser.post("/logout", &alice, &[("generation", generation(&a_page))]),
    )
    .await
    .expect("logout waited for ticket");
    assert_eq!(logged_out.status(), StatusCode::SEE_OTHER);
    // Even while the peer has not replied, retirement interrupts the GUI's
    // abandoned response waiter; late writes are not reported as rejected.
    let result = tokio::time::timeout(Duration::from_secs(5), &mut pending)
        .await
        .expect("retirement did not wake waiter");
    assert_eq!(result.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(result.text().await.unwrap().contains("outcome unconfirmed"));
    assert_eq!(
        browser.get("/dashboard", &alice).await.status(),
        StatusCode::SEE_OTHER
    );
    let replacement = browser.login("alice", ALICE).await;
    assert!(
        !browser
            .page("/dashboard", &replacement)
            .await
            .contains(&root.to_string())
    );
    assert_eq!(
        browser.get("/dashboard", &bob).await.status(),
        StatusCode::OK
    );
    drop(waiting_peer);
    drop(stop);
    server.await.unwrap().unwrap();
    assert!(owner.tracked_database(&root).await.unwrap().is_none());
    gui.kill().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_ticket_wait_allows_same_session_browsing_and_preference_changes() {
    use eidetica::{
        account::SyncSettings,
        backend::database::InMemory,
        sync::{Address, DatabaseTicket, transports::http::HttpTransport},
    };
    use tokio::{
        net::{TcpListener, TcpStream},
        task::JoinSet,
        time::timeout,
    };

    let installation = Installation::new().await;
    let mut daemon = installation.start().await;
    let client = installation.connect().await;
    let mut alice = client.login_account("alice", ALICE).await.unwrap();
    let key = alice.get_default_key().unwrap();

    let (peer, mut owner) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::with_password("bob", BOB),
    )
    .await
    .unwrap();
    peer.enable_sync().await.unwrap();
    let sync = peer.sync().unwrap();
    sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
        .await
        .unwrap();
    sync.accept_connections().await.unwrap();
    let upstream = sync.get_server_address_for("http").await.unwrap();
    let owner_key = owner.get_default_key().unwrap();
    let mut settings = Doc::new();
    settings.set("name", "Already tracked");
    let db = owner.create_database(settings, &owner_key).await.unwrap();
    let root = db.root_id();
    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(&key, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let direct = db.share_ticket().await.unwrap();
    alice
        .join(
            &direct,
            &key,
            Permission::Read,
            SyncSettings::disabled(),
            None,
        )
        .await
        .unwrap();

    let (mut gui, browser) = start_gui(&installation.native).await;
    let jar = browser.login("alice", ALICE).await;
    let detail = format!("/dashboard/database?id={root}");
    let page = browser.page(&detail, &jar).await;
    assert!(page.contains("Already tracked"));

    let gate = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ticket = DatabaseTicket::with_addresses(
        root.clone(),
        vec![Address::http(gate.local_addr().unwrap().to_string())],
    )
    .to_string();
    let fields = [
        ("generation", generation(&page)),
        ("ticket", &ticket),
        ("permission", "read"),
    ];
    let pending = browser.post("/dashboard/track", &jar, &fields);
    tokio::pin!(pending);
    // The retry has reached its only ticket address, but the relay has not
    // forwarded anything to the real peer yet.
    let waiting_peer = tokio::select! {
        peer = timeout(Duration::from_secs(10), gate.accept()) => {
            peer.expect("ticket did not reach the relay").unwrap().0
        }
        result = &mut pending => panic!("ticket returned {} before reaching the relay", result.status()),
    };
    let changed = SyncSettings::disabled().with_interval(123);
    let root_text = root.to_string();
    let edit_during_join = async {
        let current = timeout(Duration::from_secs(5), browser.page(&detail, &jar))
            .await
            .expect("same-session browse waited for ticket");
        assert!(current.contains("Already tracked"));
        let prefs = [
            ("generation", generation(&current)),
            ("id", &root_text),
            ("enabled", "false"),
            ("sync_on_commit", "false"),
            ("interval_seconds", "123"),
        ];
        let response = timeout(
            Duration::from_secs(5),
            browser.post("/dashboard/database/sync", &jar, &prefs),
        )
        .await
        .expect("same-session preference write waited for ticket");
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()["location"], detail.as_str());
    };
    tokio::select! {
        () = edit_during_join => {},
        result = &mut pending => panic!("ticket returned {} before releasing the gate", result.status()),
    }

    // Release the existing connection and relay any additional connections
    // needed for the actual authorization and transfer. Dropping the relay
    // on completion cancels its connection tasks, including idle keep-alives.
    let relay = async {
        async fn forward(mut inbound: TcpStream, upstream: String) {
            let mut outbound = TcpStream::connect(upstream).await.unwrap();
            tokio::io::copy_bidirectional(&mut inbound, &mut outbound)
                .await
                .unwrap();
        }
        let mut connections = JoinSet::new();
        connections.spawn(forward(waiting_peer, upstream.clone()));
        loop {
            tokio::select! {
                incoming = gate.accept() => {
                    connections.spawn(forward(incoming.unwrap().0, upstream.clone()));
                }
                Some(result) = connections.join_next() => result.unwrap(),
            }
        }
    };
    let result = tokio::select! {
        result = &mut pending => result,
        () = relay => unreachable!("relay stopped before the ticket completed"),
    };
    let status = result.status();
    let body = result.text().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Access granted and recorded locally"));
    assert!(body.contains(&root_text));
    assert!(
        browser
            .page(&detail, &jar)
            .await
            .contains("Already tracked")
    );

    let fresh = installation.connect().await;
    let alice = fresh.login_account("alice", ALICE).await.unwrap();
    assert_eq!(
        alice
            .tracked_database(root)
            .await
            .unwrap()
            .unwrap()
            .sync_settings,
        changed
    );
    gui.kill().await.unwrap();
    daemon.kill().await.unwrap();
    sync.stop_server().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_ticket_and_target_decisions_use_ordinary_service() {
    use eidetica::{
        account::{IdentityRegistration, SyncSettings},
        auth::{
            crypto::{PrivateKey, verify_entry_signature},
            types::{DelegatedTreeRef, TreeReference},
        },
        backend::database::InMemory,
        service::ServiceServer,
        sync::{RequestStatus, transports::http::HttpTransport},
    };

    async fn endpoint(
        username: &str,
        password: &str,
        socket: &Path,
    ) -> (
        Instance,
        tokio::sync::watch::Sender<()>,
        tokio::task::JoinHandle<eidetica::Result<()>>,
    ) {
        let (instance, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::with_password(username, password),
        )
        .await
        .unwrap();
        instance.enable_sync().await.unwrap();
        let sync = instance.sync().unwrap();
        sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
            .await
            .unwrap();
        sync.accept_connections().await.unwrap();
        let server = ServiceServer::bind(instance.clone(), socket).await.unwrap();
        let (stop, rx) = tokio::sync::watch::channel(());
        let task = tokio::spawn(server.run(rx));
        (instance, stop, task)
    }

    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let owner_socket = dir.path().join("owner.sock");
    let member_socket = dir.path().join("member.sock");
    let (sharer, stop_sharer, sharer_task) = endpoint("alice", ALICE, &owner_socket).await;
    let (requester, stop_requester, requester_task) = endpoint("bob", BOB, &member_socket).await;
    let connected = |path: &Path| Instance::connect(format!("unix://{}", path.display()));
    let owner_client = connected(&owner_socket).await.unwrap();
    let mut owner = owner_client.login_account("alice", ALICE).await.unwrap();
    owner
        .admin()
        .await
        .unwrap()
        .create_account(NewAccount::passwordless("visitor"))
        .await
        .unwrap();
    let owner_key = owner.get_default_key().unwrap();
    let member_client = connected(&member_socket).await.unwrap();
    let mut member = member_client.login_account("bob", BOB).await.unwrap();
    let member_key = member.get_default_key().unwrap();
    let (mut owner_gui, owner_web) = start_gui(&owner_socket).await;
    let (mut member_gui, member_web) = start_gui(&member_socket).await;
    let (owner_cookie, member_cookie, visitor) = tokio::join!(
        owner_web.login("alice", ALICE),
        member_web.login("bob", BOB),
        owner_web.login("visitor", ""),
    );
    let owner_page = owner_web.page("/dashboard", &owner_cookie).await;
    let member_page = member_web.page("/dashboard", &member_cookie).await;
    let visitor_page = owner_web.page("/dashboard", &visitor).await;

    // The daemon can resolve this private delegation even though the target
    // admin's connected session has no independent access to its source tree.
    let delegated_db = Database::create(&sharer, PrivateKey::generate(), Doc::new())
        .await
        .unwrap();
    let tx = delegated_db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(&member_key, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let delegation = DelegatedTreeRef {
        tree: TreeReference {
            root: delegated_db.root_id().clone(),
            tips: delegated_db.snapshot().await.unwrap().into_tips(),
        },
        permission_bounds: PermissionBounds::default(),
    };
    for (decision, delegate, require_direct_key) in [
        ("approve", false, false),
        ("reject", false, false),
        ("approve", true, false),
        ("approve", true, true),
    ] {
        let mut settings = Doc::new();
        settings.set("name", format!("Request to {decision}"));
        let db = owner.create_database(settings, &owner_key).await.unwrap();
        let root = db.root_id();
        let ticket = db.share_ticket().await.unwrap();
        let ticket_text = ticket.to_string();
        let join = [
            ("generation", generation(&member_page)),
            ("ticket", &ticket_text),
            ("permission", "read"),
        ];
        if require_direct_key {
            let enrollment = member
                .register_identity(
                    "Membership",
                    &ticket,
                    &member_key,
                    Permission::Read,
                    SyncSettings::disabled(),
                )
                .await
                .unwrap();
            assert!(matches!(enrollment, IdentityRegistration::Pending));
        } else {
            let response = member_web
                .post("/dashboard/track", &member_cookie, &join)
                .await;
            assert_eq!(
                response.status(),
                StatusCode::ACCEPTED,
                "{}",
                response.text().await.unwrap()
            );
        }
        assert!(member.tracked_database(root).await.unwrap().is_none());
        let queue = owner
            .pending_access_requests(root, &owner_key)
            .await
            .unwrap();
        let [(id, request)] = queue.as_slice() else {
            panic!("expected an exact request")
        };
        assert_eq!(request.requesting_pubkey, member_key);
        assert_eq!(request.require_direct_key, require_direct_key);
        let before = if delegate {
            // Satisfy ordinary Read only after the request is pending.
            let tx = db.new_transaction().await.unwrap();
            let settings = tx.get_settings().unwrap();
            assert!(
                settings
                    .auth_snapshot()
                    .await
                    .unwrap()
                    .get_key_by_pubkey(&member_key)
                    .is_err()
            );
            settings
                .add_delegated_tree(delegation.clone())
                .await
                .unwrap();
            tx.commit().await.unwrap();
            assert!(
                Database::can_access(&sharer, root, &member_key, &Permission::Read)
                    .await
                    .unwrap()
            );
            Some(db.snapshot().await.unwrap())
        } else {
            None
        };
        let page = owner_web.page("/dashboard/requests", &owner_cookie).await;
        assert!(page.contains(id));
        let page = owner_web.page("/dashboard/requests", &visitor).await;
        assert!(!page.contains(id));
        let mut fields = [
            ("generation", generation(&visitor_page)),
            ("database_id", &root.to_string()),
            ("request_id", id),
            ("decision", decision),
        ];
        assert_eq!(
            owner_web
                .post("/dashboard/requests/decide", &visitor, &fields)
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            owner
                .pending_access_requests(root, &owner_key)
                .await
                .unwrap()[0]
                .0,
            *id
        );
        fields[0].1 = generation(&owner_page);
        let response = owner_web
            .post("/dashboard/requests/decide", &owner_cookie, &fields)
            .await;
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            response.text().await.unwrap()
        );
        assert!(
            owner
                .pending_access_requests(root, &owner_key)
                .await
                .unwrap()
                .is_empty()
        );
        if let Some(before) = before {
            let (_, decided) = sharer
                .sync()
                .unwrap()
                .get_bootstrap_request(id)
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(decided.status, RequestStatus::Approved { .. }));
            let settings = db
                .get_settings()
                .await
                .unwrap()
                .auth_snapshot()
                .await
                .unwrap();
            let direct_grant = settings.get_key_by_pubkey(&member_key);
            let after = db.snapshot().await.unwrap();
            if require_direct_key {
                let key = direct_grant.unwrap();
                assert!(key.is_active());
                assert_eq!(*key.permissions(), Permission::Read);
                assert_ne!(after, before);
            } else {
                assert!(direct_grant.is_err());
                assert_eq!(after, before);
            }
            continue;
        }
        let response = member_web
            .post("/dashboard/track", &member_cookie, &join)
            .await;
        if decision == "approve" {
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "{}",
                response.text().await.unwrap()
            );
            let new_login = connected(&member_socket).await.unwrap();
            let member = new_login.login_account("bob", BOB).await.unwrap();
            assert_eq!(
                member
                    .open_database(root)
                    .await
                    .unwrap()
                    .current_permission()
                    .await
                    .unwrap(),
                Permission::Read
            );
            let snapshot = db.snapshot().await.unwrap();
            let tip = db.get_entry(&snapshot.tips()[0]).await.unwrap();
            verify_entry_signature(&tip, &owner_key).unwrap();
        } else {
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{}",
                response.text().await.unwrap()
            );
            assert!(member.tracked_database(root).await.unwrap().is_none());
        }
    }
    owner_gui.kill().await.unwrap();
    member_gui.kill().await.unwrap();
    drop((stop_sharer, stop_requester));
    sharer_task.await.unwrap().unwrap();
    requester_task.await.unwrap().unwrap();
    sharer.sync().unwrap().stop_server().await.unwrap();
    requester.sync().unwrap().stop_server().await.unwrap();
}
