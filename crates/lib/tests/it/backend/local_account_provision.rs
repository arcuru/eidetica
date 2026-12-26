//! File-backed SQLite checks for the durable boundary of account provisioning.

use std::{path::PathBuf, sync::Arc};

use eidetica::{
    Error, FixedClock, Instance, NewAccount,
    account::{Account, AccountError},
    auth::{AuthKey, AuthSettings, Permission, crypto::PrivateKey},
    backend::{
        BackendError, BackendImpl, DerivedCachePolicy, SplitBackend,
        database::{InMemory, Sqlite},
    },
};
use sqlx::{ConnectOptions, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use tempfile::TempDir;

enum Layout {
    Direct,
    Split,
}

struct ProvisionDb(TempDir, Layout);

struct Persisted {
    roots: Vec<(String, i64)>,
    verified_tips: Vec<(String, String)>,
    local_rows: Vec<(String, Vec<u8>)>,
}

impl ProvisionDb {
    async fn new(layout: Layout) -> Self {
        let db = Self(tempfile::tempdir().unwrap(), layout);
        // Bootstrap the owner's device grant before observing the frontier,
        // and keep last_login constant across subsequent owner sessions.
        Instance::create_backend_with_clock(
            db.backend().await,
            Arc::new(FixedClock::default()),
            NewAccount::passwordless("owner"),
        )
        .await
        .unwrap();
        db
    }

    fn path(&self) -> PathBuf {
        self.0.path().join("provision.db")
    }

    async fn backend(&self) -> Box<dyn BackendImpl> {
        match self.1 {
            Layout::Direct => Box::new(Sqlite::open(self.path()).await.unwrap()),
            Layout::Split => Box::new(SplitBackend::new(
                Box::new(
                    Sqlite::open_with_memory_cache(self.path(), DerivedCachePolicy::persistent())
                        .await
                        .unwrap(),
                ),
                Box::new(InMemory::new()),
            )),
        }
    }

    async fn open(&self) -> Instance {
        Instance::open_backend_with_clock(self.backend().await, Arc::new(FixedClock::default()))
            .await
            .unwrap()
    }

    async fn connect(&self) -> SqliteConnection {
        SqliteConnectOptions::new()
            .filename(self.path())
            .connect()
            .await
            .unwrap()
    }

    async fn persisted(&self) -> Persisted {
        let mut db = self.connect().await;
        let roots = sqlx::query_as(
            "SELECT id, verification_status FROM entries WHERE is_root = 1 ORDER BY id",
        )
        .fetch_all(&mut db)
        .await
        .unwrap();
        let verified_tips = sqlx::query_as(
            "SELECT tree_id, entry_id FROM verified_tips ORDER BY tree_id, entry_id",
        )
        .fetch_all(&mut db)
        .await
        .unwrap();
        let local_rows = sqlx::query_as("SELECT name, data FROM local_accounts ORDER BY name")
            .fetch_all(&mut db)
            .await
            .unwrap();
        db.close().await.unwrap();
        Persisted {
            roots,
            verified_tips,
            local_rows,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Attempt {
    Accepted,
    InvalidLocalState,
    InsertFault,
    UnexpectedError,
}

async fn assert_provision_refused_twice(db: &ProvisionDb, names: [&str; 2], expected: Attempt) {
    let before = db.persisted().await;
    let mut attempts = Vec::new();
    for name in names {
        let outcome = {
            let instance = db.open().await;
            let owner = instance.login_account("owner", "").await.unwrap();
            let admin = owner.admin().await.unwrap();
            match admin.create_account(NewAccount::passwordless(name)).await {
                Ok(_) => Attempt::Accepted,
                Err(Error::Account(err)) if matches!(*err, AccountError::InvalidLocalState) => {
                    Attempt::InvalidLocalState
                }
                Err(Error::Backend(err))
                    if matches!(
                        err.as_ref(),
                        BackendError::SqlxError { source: Some(sqlx::Error::Database(source)), .. }
                            if source.message() == "injected provision login insert failure"
                    ) =>
                {
                    Attempt::InsertFault
                }
                Err(_) => Attempt::UnexpectedError,
            }
        };
        // Reopen the file after dropping every application handle. Compare
        // credential rows byte-for-byte without putting their bytes in output.
        let after = db.persisted().await;
        attempts.push((
            outcome,
            after.roots == before.roots,
            after.verified_tips == before.verified_tips,
            after.local_rows == before.local_rows,
            after.roots.len(),
        ));
    }

    assert!(
        attempts
            .iter()
            .all(|(outcome, roots, tips, rows, _)| outcome == &expected
                && *roots
                && *tips
                && *rows),
        "expected {expected:?} with no durable delta; before had {} roots; \
         each attempt (outcome, unchanged raw roots/status, unchanged Verified frontier, \
         unchanged login/state rows, raw root count): {attempts:?}",
        before.roots.len(),
    );
}

#[tokio::test]
async fn provision_rejects_malformed_twice_no_delta() {
    let db = ProvisionDb::new(Layout::Direct).await;
    let mut sql = db.connect().await;
    let inserted =
        sqlx::query("INSERT INTO local_accounts (name, data) VALUES ('login:unrelated', X'7B')")
            .execute(&mut sql)
            .await
            .unwrap();
    assert_eq!(inserted.rows_affected(), 1);
    sql.close().await.unwrap();

    // If the first call accepts bad history, its login must not short-circuit
    // the second attempt through the duplicate-name check.
    assert_provision_refused_twice(&db, ["newbie", "other-newbie"], Attempt::InvalidLocalState)
        .await;
}

#[tokio::test]
async fn provision_login_insert_fault_twice_no_delta() {
    let db = ProvisionDb::new(Layout::Direct).await;
    let mut sql = db.connect().await;
    sqlx::query(
        "CREATE TRIGGER provision_insert_fault BEFORE INSERT ON local_accounts
         WHEN NEW.name = 'login:newbie'
         BEGIN SELECT RAISE(ABORT, 'injected provision login insert failure'); END",
    )
    .execute(&mut sql)
    .await
    .unwrap();
    sql.close().await.unwrap();

    assert_provision_refused_twice(&db, ["newbie"; 2], Attempt::InsertFault).await;
}

#[tokio::test]
async fn provision_split_sqlite_refusal_and_success() {
    let db = ProvisionDb::new(Layout::Split).await;
    let mut sql = db.connect().await;
    sqlx::query("INSERT INTO local_accounts (name, data) VALUES ('login:unrelated', X'7B')")
        .execute(&mut sql)
        .await
        .unwrap();
    sql.close().await.unwrap();

    assert_provision_refused_twice(&db, ["newbie"; 2], Attempt::InvalidLocalState).await;

    let mut sql = db.connect().await;
    sqlx::query("DELETE FROM local_accounts WHERE name = 'login:unrelated'")
        .execute(&mut sql)
        .await
        .unwrap();
    sql.close().await.unwrap();

    let login_id = {
        let instance = db.open().await;
        let owner = instance.login_account("owner", "").await.unwrap();
        owner
            .admin()
            .await
            .unwrap()
            .create_account(NewAccount::passwordless("newbie"))
            .await
            .unwrap()
    };
    // Reopening also replaces the split's cache: the fresh login and root
    // must both come from the primary.
    let instance = db.open().await;
    let newcomer = instance.login_account("newbie", "").await.unwrap();
    assert_eq!(newcomer.login_id(), login_id);
    newcomer.account().get_name().await.unwrap();
}

#[tokio::test]
async fn provision_bootstrap_refuses_before_system_history_and_reports_later_grant_failure() {
    let db = ProvisionDb(tempfile::tempdir().unwrap(), Layout::Direct);
    drop(db.backend().await);
    let mut sql = db.connect().await;
    sqlx::query("INSERT INTO local_accounts VALUES ('login:bad', X'7B')")
        .execute(&mut sql)
        .await
        .unwrap();
    sql.close().await.unwrap();
    assert!(
        Instance::create_backend(db.backend().await, NewAccount::passwordless("owner"))
            .await
            .is_err()
    );
    let backend = db.backend().await;
    assert!(backend.all_roots().await.unwrap().is_empty());
    assert!(backend.get_instance_metadata().await.unwrap().is_none());
    assert!(backend.get_instance_secrets().await.unwrap().is_none());
    drop(backend);

    // Fail the first or second grant, not the preceding atomic pair. No
    // bootstrap-on-open or second Account is needed to log in afterwards.
    for previous in [0, 1] {
        let db = ProvisionDb(tempfile::tempdir().unwrap(), Layout::Direct);
        drop(db.backend().await);
        let mut sql = db.connect().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER fail_grant BEFORE INSERT ON entries
             WHEN NEW.is_root=0 AND (SELECT count(*) FROM entries WHERE is_root=0)={previous}
             BEGIN SELECT RAISE(ABORT, 'injected grant failure'); END"
        )))
        .execute(&mut sql)
        .await
        .unwrap();
        sql.close().await.unwrap();
        let err = Instance::create_backend(db.backend().await, NewAccount::passwordless("owner"))
            .await
            .unwrap_err();
        let id = err
            .created_database_id()
            .expect("pair committed before grants");
        let persisted = db.persisted().await;
        assert_eq!(persisted.roots.len(), 3);
        assert!(
            persisted
                .verified_tips
                .contains(&(id.to_string(), id.to_string()))
        );
        assert_eq!(persisted.local_rows.len(), 2);
        let mut sql = db.connect().await;
        sqlx::query("DROP TRIGGER fail_grant")
            .execute(&mut sql)
            .await
            .unwrap();
        sql.close().await.unwrap();
        let instance = db.open().await;
        let owner = instance.login_account("owner", "").await.unwrap();
        assert_eq!(owner.account().id(), id);
        assert_eq!(owner.is_admin().await.unwrap(), previous == 1);
    }
}

#[tokio::test]
async fn provision_promotion_and_state_faults_roll_back_genesis() {
    for fault in [
        "BEFORE INSERT ON verified_tips BEGIN SELECT RAISE(ABORT, 'promotion failure'); END",
        "BEFORE UPDATE OF verification_status ON entries BEGIN SELECT RAISE(IGNORE); END",
        "BEFORE INSERT ON local_accounts WHEN NEW.name LIKE 'account-state:%' BEGIN SELECT RAISE(ABORT, 'state failure'); END",
    ] {
        let db = ProvisionDb::new(Layout::Direct).await;
        let before = db.persisted().await;
        let mut sql = db.connect().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE TRIGGER fail_install {fault}"
        )))
        .execute(&mut sql)
        .await
        .unwrap();
        sql.close().await.unwrap();
        {
            let instance = db.open().await;
            let owner = instance.login_account("owner", "").await.unwrap();
            let error = owner
                .admin()
                .await
                .unwrap()
                .create_account(NewAccount::passwordless("new"))
                .await
                .unwrap_err();
            assert!(error.created_database_id().is_none());
        }
        let after = db.persisted().await;
        assert_eq!(before.roots, after.roots);
        assert_eq!(before.verified_tips, after.verified_tips);
        assert!(before.local_rows == after.local_rows);
    }
}

#[tokio::test]
async fn provision_failed_commit_returns_only_uncertain_intent() {
    let db = ProvisionDb::new(Layout::Direct).await;
    let before = db.persisted().await;
    let mut sql = db.connect().await;
    sqlx::query("CREATE TABLE commit_probe (missing TEXT REFERENCES local_accounts(name) DEFERRABLE INITIALLY DEFERRED)").execute(&mut sql).await.unwrap();
    sqlx::query("CREATE TRIGGER fail_commit AFTER INSERT ON local_accounts BEGIN INSERT INTO commit_probe VALUES ('missing'); END").execute(&mut sql).await.unwrap();
    sql.close().await.unwrap();
    let expected = {
        let instance = db.open().await;
        let owner = instance.login_account("owner", "").await.unwrap();
        let admin = owner.admin().await.unwrap();
        let prepared = admin
            .prepare_account(NewAccount::with_password("uncertain", "test secret"))
            .await
            .unwrap();
        let expected = prepared.intent().clone();
        let err = admin.install_prepared(prepared).await.unwrap_err();
        assert!(err.created_database_id().is_none());
        assert!(!format!("{err:?}").contains("test secret"));
        assert!(
            matches!(err, Error::Account(ref e) if matches!(e.as_ref(), AccountError::ProvisionOutcomeUnknown { intent } if **intent == expected))
        );
        expected
    };
    let instance = db.open().await;
    assert!(expected.login(&instance, "test secret").await.is_err());
    let after = db.persisted().await;
    assert_eq!(before.roots, after.roots);
    assert_eq!(before.verified_tips, after.verified_tips);
    assert!(before.local_rows == after.local_rows);
}

#[tokio::test]
async fn provision_login_race_owns_only_one_root_and_exact_receipt() {
    let db = ProvisionDb::new(Layout::Direct).await;
    let before = db.persisted().await;
    let (winner, other) = {
        let instance = db.open().await;
        let owner = instance.login_account("owner", "").await.unwrap();
        let admin = owner.admin().await.unwrap();
        let login = NewAccount::passwordless("contested");
        let first = admin.prepare_account(login.clone()).await.unwrap();
        let second = admin.prepare_account(login).await.unwrap();
        let a = first.intent().clone();
        let b = second.intent().clone();
        let results = tokio::join!(
            admin.install_prepared(first),
            admin.install_prepared(second)
        );
        match results {
            (Ok(receipt), Err(_)) if receipt == a => (a, b),
            (Err(_), Ok(receipt)) if receipt == b => (b, a),
            _ => panic!("expected exactly one committed pair"),
        }
    };
    let after = db.persisted().await;
    assert_eq!(after.roots.len(), before.roots.len() + 1);
    assert_eq!(after.local_rows.len(), before.local_rows.len() + 2);
    let instance = db.open().await;
    assert!(other.login(&instance, "").await.is_err());
    assert!(after.local_rows == db.persisted().await.local_rows);
    assert_eq!(
        winner.login(&instance, "").await.unwrap().account().id(),
        &winner.root
    );
}

#[tokio::test]
async fn provision_large_directory() {
    let db = ProvisionDb::new(Layout::Direct).await;
    let mut sql = db.connect().await;
    // Reuse the synthetic owner's valid envelope and root, but give every
    // directory record its own name and opaque ID. Include the owner in 16,384.
    let inserted = sqlx::query(
        "WITH RECURSIVE n(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM n WHERE i < 16383)
         INSERT INTO local_accounts (name, data)
         SELECT 'login:fixture-' || i,
                CAST(json_set(CAST(data AS TEXT), '$.info.username', 'fixture-' || i,
                              '$.login_id', 'opaque-' || i) AS BLOB)
         FROM local_accounts, n WHERE name = 'login:owner'",
    )
    .execute(&mut sql)
    .await
    .unwrap();
    assert_eq!(inserted.rows_affected(), 16_383);
    sql.close().await.unwrap();

    let login_id = {
        let instance = db.open().await;
        let owner = instance.login_account("owner", "").await.unwrap();
        owner
            .admin()
            .await
            .unwrap()
            .create_account(NewAccount::passwordless("newbie"))
            .await
            .unwrap()
    };
    let instance = db.open().await;
    let newcomer = instance.login_account("newbie", "").await.unwrap();
    assert_eq!(newcomer.login_id(), login_id);
    newcomer.account().get_name().await.unwrap();
}

#[tokio::test]
async fn provision_existing_root() {
    let db = ProvisionDb::new(Layout::Direct).await;
    let key = PrivateKey::generate();
    let root = {
        let instance = db.open().await;
        let mut auth = AuthSettings::new();
        auth.add_key(
            &key.public_key(),
            AuthKey::active(None, Permission::Admin(0)),
        )
        .unwrap();
        let account = Account::create(&instance, key.clone(), "Existing Account", auth)
            .await
            .unwrap();
        assert_eq!(account.get_name().await.unwrap(), "Existing Account");
        account.id().clone()
    };
    let before = db.persisted().await;
    let login_id = {
        let instance = db.open().await;
        let owner = instance.login_account("owner", "").await.unwrap();
        owner
            .admin()
            .await
            .unwrap()
            .register_account_login(&root, key, NewAccount::passwordless("newbie"))
            .await
            .unwrap()
    };
    let after = db.persisted().await;
    assert_eq!(
        after.roots, before.roots,
        "registration must not create a root"
    );
    let instance = db.open().await;
    let newcomer = instance.login_account("newbie", "").await.unwrap();
    assert_eq!(newcomer.login_id(), login_id);
    assert_eq!(newcomer.account().id(), &root);
    assert_eq!(
        newcomer.account().get_name().await.unwrap(),
        "Existing Account"
    );
}
