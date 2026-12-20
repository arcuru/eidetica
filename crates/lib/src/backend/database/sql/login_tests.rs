//! Exercise the native login CAS against real SQL storage, without account genesis on SQL.

use serde_json::Value;
use sqlx::Executor;

use super::{DbKind, SqlxBackend};
use crate::{
    Error, Instance, NewAccount,
    account::AccountError,
    backend::{BackendError, BackendImpl, database::InMemory},
};

const CANDIDATE: &str = "login:candidate";
const CANDIDATE_ID: &str = "candidate-id";
const CANDIDATE_STATE: &str = "account-state:candidate-id";

struct LoginDb {
    backend: SqlxBackend,
    #[cfg(feature = "sqlite")]
    directory: Option<tempfile::TempDir>,
    #[cfg(feature = "postgres")]
    schema: Option<String>,
}

impl LoginDb {
    async fn open() -> Option<Self> {
        let matrix_backend = std::env::var("TEST_BACKEND");
        if matches!(matrix_backend.as_deref(), Ok("inmemory" | "service")) {
            return None;
        }
        if matrix_backend.as_deref() == Ok("postgres") {
            #[cfg(feature = "postgres")]
            {
                let url = std::env::var("TEST_POSTGRES_URL")
                    .unwrap_or_else(|_| "postgres://localhost/eidetica_test".to_owned());
                let schema = format!("test_login_{}", uuid::Uuid::new_v4().simple());
                return Some(Self {
                    backend: SqlxBackend::connect_postgres_with_schema(&url, Some(schema.clone()))
                        .await
                        .unwrap(),
                    schema: Some(schema),
                    #[cfg(feature = "sqlite")]
                    directory: None,
                });
            }
            #[cfg(not(feature = "postgres"))]
            return None;
        }
        #[cfg(feature = "sqlite")]
        {
            let directory = tempfile::tempdir().unwrap();
            Some(Self {
                backend: SqlxBackend::open_sqlite(directory.path().join("login.db"))
                    .await
                    .unwrap(),
                directory: Some(directory),
                #[cfg(feature = "postgres")]
                schema: None,
            })
        }
        #[cfg(not(feature = "sqlite"))]
        None
    }

    async fn insert_history(&self, name: &str, bytes: &[u8]) {
        sqlx::query("INSERT INTO local_accounts (name, data) VALUES ($1, $2)")
            .bind(name)
            .bind(bytes)
            .execute(self.backend.pool())
            .await
            .unwrap();
    }

    async fn remove_history(&self, name: &str) {
        assert_eq!(
            sqlx::query("DELETE FROM local_accounts WHERE name = $1")
                .bind(name)
                .execute(self.backend.pool())
                .await
                .unwrap()
                .rows_affected(),
            1
        );
    }

    async fn rows(&self) -> Vec<(String, Vec<u8>)> {
        sqlx::query_as("SELECT name, data FROM local_accounts ORDER BY name")
            .fetch_all(self.backend.pool())
            .await
            .unwrap()
    }

    async fn insert_login(&self, bytes: &[u8]) -> crate::Result<bool> {
        self.backend
            .compare_exchange_local_account_record(CANDIDATE, None, bytes)
            .await
    }

    #[cfg(feature = "sqlite")]
    async fn reopen_sqlite(mut self) -> Self {
        if let Some(directory) = &self.directory {
            self.backend.pool().close().await;
            // Release the file owner before going through the real constructor again.
            drop(self.backend);
            self.backend = SqlxBackend::open_sqlite(directory.path().join("login.db"))
                .await
                .unwrap();
        }
        self
    }

    #[cfg(not(feature = "sqlite"))]
    async fn reopen_sqlite(self) -> Self {
        self
    }

    async fn cleanup(self) {
        #[cfg(feature = "postgres")]
        if let Some(schema) = &self.schema {
            // SAFETY: the name is generated solely from a fixed prefix and a UUID.
            self.backend
                .pool()
                .execute(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
                .await
                .unwrap();
        }
        self.backend.pool().close().await;
    }
}

async fn owner_login() -> Value {
    // As in local_account_provision, bootstrap the product's passwordless owner
    // and use its real native envelope, not a hand-written credential bundle.
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let bytes = instance
        .require_local_engine()
        .unwrap()
        .local_account_record("login:owner")
        .await
        .unwrap()
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn login(owner: &Value, username: &str, id: &str) -> Vec<u8> {
    let mut record = owner.clone();
    record["info"]["username"] = username.into();
    record["login_id"] = id.into();
    serde_json::to_vec(&record).unwrap()
}

fn assert_invalid(result: crate::Result<bool>, case: &str) {
    assert!(
        matches!(result, Err(Error::Account(ref error)) if matches!(**error, AccountError::InvalidLocalState)),
        "{case}: expected invalid local state, got {result:?}"
    );
}

#[tokio::test]
async fn provision_sql_rejects_malformed_login_history() {
    let Some(mut db) = LoginDb::open().await else {
        return;
    };
    let owner = owner_login().await;
    let candidate = login(&owner, "candidate", CANDIDATE_ID);
    let escaped_id = String::from_utf8(login(&owner, "history", CANDIDATE_ID))
        .unwrap()
        .replace(r#""candidate-id""#, r#""\u0063andidate-id""#)
        .into_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&escaped_id).unwrap()["login_id"],
        CANDIDATE_ID
    );

    let mut bad_credentials = owner.clone();
    bad_credentials["info"]["credentials"] = Value::Null;
    for (case, history) in [
        ("truncated JSON", b"{".to_vec()),
        (
            "malformed credential envelope",
            login(&bad_credentials, "history", "other-id"),
        ),
        ("username alias", login(&owner, "other-name", "other-id")),
        ("escaped ID alias without a state row", escaped_id),
    ] {
        db.insert_history("login:history", &history).await;
        let before = db.rows().await;
        let outcome = db.insert_login(&candidate).await;
        db = db.reopen_sqlite().await;
        assert_invalid(outcome, case);
        assert!(db.rows().await == before, "{case}: changed durable rows");
        db.remove_history("login:history").await;
    }
    // No state record exists for these unrelated legacy aliases. A scanner
    // checking only the candidate ID would accept both.
    db.insert_history("login:left", &login(&owner, "left", "same\0id"))
        .await;
    db.insert_history("login:right", &login(&owner, "right", "same\0id"))
        .await;
    assert_invalid(db.insert_login(&candidate).await, "unrelated duplicate ID");
    db.remove_history("login:right").await;
    assert!(db.insert_login(&candidate).await.unwrap());
    db.cleanup().await;
}

#[tokio::test]
async fn provision_sql_accepts_login_history_past_64_mib() {
    let Some(db) = LoginDb::open().await else {
        return;
    };
    let owner = owner_login().await;
    let history = login(&owner, "history", "historical-id");
    // There must be meaningful JSON on the far side of any size/chunk cutoff,
    // not just optional trailing whitespace. Include every JSON whitespace byte.
    let split = history.iter().position(|&byte| byte == b':').unwrap() + 1;
    const LIMIT: usize = 64 << 20;
    let mut candidate = login(&owner, "candidate", CANDIDATE_ID);
    let keys = "login:history".len() + CANDIDATE.len();
    let mut padded = Vec::with_capacity(LIMIT);
    padded.extend_from_slice(&history[..split]);
    padded.resize(
        split + LIMIT - 1 - keys - candidate.len() - history.len() - 4,
        b' ',
    );
    padded.extend_from_slice(b"\t\n\r ");
    padded.extend_from_slice(&history[split..]);
    let length = padded.len() as i64;
    db.insert_history("login:history", &padded).await;
    drop(padded);

    // Count login keys and payloads, including the proposed record. Reset
    // only the two synthetic slots between independent insert attempts.
    for total in [LIMIT - 1, LIMIT, LIMIT + 1] {
        assert_eq!(length as usize + keys + candidate.len(), total);
        assert!(db.insert_login(&candidate).await.unwrap());
        if total != LIMIT + 1 {
            db.remove_history(CANDIDATE).await;
            db.remove_history(CANDIDATE_STATE).await;
            candidate.push(b' ');
        }
    }
    // Already above the former budget before the next proposal.
    let next = login(&owner, "next", "next-id");
    assert!(
        db.backend
            .compare_exchange_local_account_record("login:next", None, &next)
            .await
            .unwrap()
    );
    assert!(
        db.backend
            .local_account_record(CANDIDATE)
            .await
            .unwrap()
            .as_deref()
            == Some(candidate.as_slice())
    );
    let (retained,): (i64,) = sqlx::query_as(
        "SELECT CAST(length(data) AS BIGINT) FROM local_accounts WHERE name = 'login:history'",
    )
    .fetch_one(db.backend.pool())
    .await
    .unwrap();
    assert_eq!(retained, length);
    db.cleanup().await;
}

#[tokio::test]
async fn provision_sql_count_boundary() {
    for count in [16_383_i32, 16_384, 16_385] {
        let Some(db) = LoginDb::open().await else {
            return;
        };
        let owner = owner_login().await;
        let template = String::from_utf8(login(&owner, "history-0", "history-0")).unwrap();
        // Generate distinct, matching usernames and IDs in a single insert.
        let data = match db.backend.kind {
            DbKind::Sqlite => "CAST(record AS BLOB)",
            DbKind::Postgres => "convert_to(record, 'UTF8')",
        };
        // SAFETY: only the fixed dialect expression is interpolated.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "WITH RECURSIVE numbers(n) AS (
                SELECT 1 UNION ALL SELECT n + 1 FROM numbers WHERE n < $1
             ), history AS (
                SELECT 'history-' || CAST(n AS TEXT) AS username,
                       replace($2, '\"history-0\"', '\"history-' || CAST(n AS TEXT) || '\"') AS record
                FROM numbers
             )
             INSERT INTO local_accounts (name, data)
             SELECT 'login:' || username, {data} FROM history"
        )))
        .bind(count - 1)
        .bind(template)
        .execute(db.backend.pool())
        .await
        .unwrap();

        // The NUL is escaped in the envelope; bind the original JSON as bytes.
        let escaped = login(&owner, "escaped", "historical\0id");
        db.insert_history("login:escaped", &escaped).await;
        let (actual,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM local_accounts WHERE name LIKE 'login:%'")
                .fetch_one(db.backend.pool())
                .await
                .unwrap();
        assert_eq!(actual, i64::from(count));

        let candidate = login(&owner, "candidate", CANDIDATE_ID);
        let start = std::time::Instant::now();
        let result = db.insert_login(&candidate).await;
        eprintln!(
            "provision_sql_count_boundary: db={:?} count={actual} elapsed={:?}",
            db.backend.kind,
            start.elapsed()
        );
        assert!(result.unwrap());
        for (name, original) in [(CANDIDATE, candidate), ("login:escaped", escaped)] {
            let retained = db.backend.local_account_record(name).await.unwrap();
            assert!(retained == Some(original), "login bytes changed");
        }
        assert!(
            db.backend
                .local_account_record(CANDIDATE_STATE)
                .await
                .unwrap()
                .is_some()
        );
        db.cleanup().await;
    }
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn provision_sqlite_refuses_blob_impostors_on_one_lease() {
    let db = SqlxBackend::sqlite_in_memory().await.unwrap();
    let candidate = login(&owner_login().await, "candidate", CANDIDATE_ID);
    for key in ["login:history", CANDIDATE_STATE] {
        // BLOB and TEXT with the same bytes don't conflict on a SQLite PK.
        sqlx::query("INSERT INTO local_accounts VALUES ($1, X'')")
            .bind(key.as_bytes())
            .execute(db.pool())
            .await
            .unwrap();
        assert_invalid(
            db.compare_exchange_local_account_record(CANDIDATE, None, &candidate)
                .await,
            key,
        );
        assert!(db.local_account_record(CANDIDATE).await.unwrap().is_none());
        assert_eq!(
            db.pool()
                .execute("DELETE FROM local_accounts WHERE typeof(name)='blob'")
                .await
                .unwrap()
                .rows_affected(),
            1
        );
    }
    assert!(
        db.compare_exchange_local_account_record(CANDIDATE, None, &candidate)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn provision_sql_scan_error_is_not_corruption() {
    let Some(db) = LoginDb::open().await else {
        return;
    };
    // Both preflight probes need only `name`; the first projection of `data`
    // must surface the engine error rather than reporting malformed history.
    let candidate = login(&owner_login().await, "candidate", CANDIDATE_ID);
    let pool = db.backend.pool();
    pool.execute("ALTER TABLE local_accounts RENAME COLUMN data TO unavailable")
        .await
        .unwrap();
    let result = db.insert_login(&candidate).await;
    assert!(matches!(result, Err(Error::Backend(e)) if e.is_sql_error()));
    pool.execute("ALTER TABLE local_accounts RENAME COLUMN unavailable TO data")
        .await
        .unwrap();
    assert!(db.rows().await.is_empty());
    assert!(db.insert_login(&candidate).await.unwrap());
    db.cleanup().await;
}

#[tokio::test]
async fn provision_sql_commit_failure_is_uncertain() {
    let Some(db) = LoginDb::open().await else {
        return;
    };
    // A deferred constraint fails only at COMMIT, after both inserts. A
    // real driver failure there need not tell us whether storage committed.
    let pool = db.backend.pool();
    pool.execute("CREATE TABLE commit_probe (missing TEXT REFERENCES local_accounts(name) DEFERRABLE INITIALLY DEFERRED)").await.unwrap();
    match db.backend.kind {
        DbKind::Sqlite => {
            pool.execute("CREATE TRIGGER fault AFTER INSERT ON local_accounts BEGIN INSERT INTO commit_probe VALUES ('missing'); END").await.unwrap();
        }
        DbKind::Postgres => {
            pool.execute("CREATE FUNCTION fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO commit_probe VALUES ('missing'); RETURN NEW; END $$").await.unwrap();
            pool.execute("CREATE TRIGGER fault AFTER INSERT ON local_accounts FOR EACH ROW EXECUTE FUNCTION fail_commit()").await.unwrap();
        }
    }
    let candidate = login(&owner_login().await, "candidate", CANDIDATE_ID);
    assert!(
        matches!(db.insert_login(&candidate).await, Err(Error::Backend(e)) if matches!(*e, BackendError::LocalLoginOutcomeUnknown))
    );
    let db = db.reopen_sqlite().await;
    assert!(db.rows().await.is_empty());
    let remove_fault = match db.backend.kind {
        DbKind::Sqlite => "DROP TRIGGER fault",
        DbKind::Postgres => "DROP TRIGGER fault ON local_accounts",
    };
    db.backend.pool().execute(remove_fault).await.unwrap();
    assert!(
        db.backend
            .compare_exchange_local_account_record("other", None, b"new lease")
            .await
            .unwrap()
    );
    db.cleanup().await;
}

#[tokio::test]
async fn provision_sql_second_insert_fault_rolls_back_first() {
    let Some(mut db) = LoginDb::open().await else {
        return;
    };
    let owner = owner_login().await;
    let candidate = login(&owner, "candidate", CANDIDATE_ID);
    db.insert_history("login:owner", &login(&owner, "owner", "owner-id"))
        .await;

    // Fail only once the counterpart is visible to the writer. This proves
    // the SQL fault follows a real first write, regardless of insert order.
    let install_fault =
        match db.backend.kind {
            DbKind::Sqlite => {
                "CREATE TRIGGER provision_second_insert BEFORE INSERT ON local_accounts
             WHEN NEW.name IN ('login:candidate', 'account-state:candidate-id')
             AND EXISTS (SELECT 1 FROM local_accounts
                         WHERE name IN ('login:candidate', 'account-state:candidate-id')
                         AND name <> NEW.name)
             BEGIN SELECT RAISE(ABORT, 'provision_second_insert'); END"
            }
            DbKind::Postgres => {
                db.backend.pool().execute(
                "CREATE FUNCTION provision_first_insert_present(incoming TEXT) RETURNS BOOLEAN
                 LANGUAGE SQL VOLATILE AS $$
                   SELECT EXISTS (SELECT 1 FROM local_accounts
                                  WHERE name IN ('login:candidate', 'account-state:candidate-id')
                                  AND name <> incoming)
                 $$",
            ).await.unwrap();
                "ALTER TABLE local_accounts ADD CONSTRAINT provision_second_insert
             CHECK (name NOT IN ('login:candidate', 'account-state:candidate-id')
                    OR NOT provision_first_insert_present(name))"
            }
        };
    db.backend.pool().execute(install_fault).await.unwrap();
    // An isolated PG pool has two slots. Hold one so the observations and
    // retry have to make progress using the slot that ran the failed write.
    let held = if db.backend.kind == DbKind::Postgres {
        Some(db.backend.pool().acquire().await.unwrap())
    } else {
        None
    };
    let before = db.rows().await;
    let outcome = db.insert_login(&candidate).await;
    db = db.reopen_sqlite().await;
    assert!(
        matches!(outcome, Err(Error::Backend(ref error)) if matches!(
            error.as_ref(),
            BackendError::SqlxError { source: Some(sqlx::Error::Database(source)), .. }
                if source.message().contains("provision_second_insert")
        )),
        "expected the injected SQL fault on the second insert, got {outcome:?}"
    );
    assert!(db.rows().await == before, "first write survived the fault");

    let remove_fault = match db.backend.kind {
        DbKind::Sqlite => "DROP TRIGGER provision_second_insert",
        DbKind::Postgres => "ALTER TABLE local_accounts DROP CONSTRAINT provision_second_insert",
    };
    db.backend.pool().execute(remove_fault).await.unwrap();
    assert!(db.insert_login(&candidate).await.unwrap());
    assert!(
        db.backend
            .local_account_record(CANDIDATE)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        db.backend
            .local_account_record(CANDIDATE_STATE)
            .await
            .unwrap()
            .is_some()
    );
    drop(held);
    db.cleanup().await;
}
