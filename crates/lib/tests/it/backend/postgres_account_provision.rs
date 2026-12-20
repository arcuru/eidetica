//! Observe paired provisioning from outside the PostgreSQL writer transaction.

use std::{sync::Arc, time::Duration};

use eidetica::{
    Error, FixedClock, Instance, NewAccount,
    backend::{BackendError, VerificationStatus, database::SqlxBackend},
};
use sqlx::{Connection, Executor, PgConnection};

struct Persisted {
    entries: Vec<(String, i64, i64)>,
    verified_tips: Vec<(String, String)>,
    local_rows: Vec<(String, Vec<u8>)>,
}

impl Persisted {
    async fn read(sql: &mut PgConnection) -> Self {
        Self {
            entries: sqlx::query_as(
                "SELECT id, is_root, verification_status FROM entries ORDER BY id",
            )
            .fetch_all(&mut *sql)
            .await
            .unwrap(),
            verified_tips: sqlx::query_as(
                "SELECT tree_id, entry_id FROM verified_tips ORDER BY tree_id, entry_id",
            )
            .fetch_all(&mut *sql)
            .await
            .unwrap(),
            local_rows: sqlx::query_as("SELECT name, data FROM local_accounts ORDER BY name")
                .fetch_all(&mut *sql)
                .await
                .unwrap(),
        }
    }
}

async fn reopen(url: &str, schema: &str) -> Instance {
    SqlxBackend::test_await_postgres_namespace_release(url, schema, Duration::from_secs(5))
        .await
        .unwrap();
    let backend = SqlxBackend::test_connect_postgres_schema(url, schema.to_owned())
        .await
        .unwrap();
    Instance::open_backend_with_clock(Box::new(backend), Arc::new(FixedClock::default()))
        .await
        .unwrap()
}

#[tokio::test]
async fn provision_postgres_login_insert_fault_rolls_back_genesis() {
    if std::env::var("TEST_BACKEND").as_deref() != Ok("postgres") {
        return;
    }
    let url = std::env::var("TEST_POSTGRES_URL").unwrap();
    let schema = format!("provision_{}", uuid::Uuid::new_v4().simple());
    let backend = SqlxBackend::test_connect_postgres_schema(&url, schema.clone())
        .await
        .unwrap();
    let (instance, owner) = Instance::create_backend_with_clock(
        Box::new(backend),
        Arc::new(FixedClock::default()),
        NewAccount::passwordless("owner"),
    )
    .await
    .unwrap();

    let mut sql = PgConnection::connect(&url).await.unwrap();
    sqlx::query("SELECT set_config('search_path', $1, false)")
        .bind(&schema)
        .execute(&mut sql)
        .await
        .unwrap();
    let before = Persisted::read(&mut sql).await;
    let roots = before
        .entries
        .iter()
        .filter(|(_, root, _)| *root == 1)
        .count();
    // A trigger error alone doesn't prove we reached the post-genesis write.
    // Use a distinct error if the writer cannot see exactly one new root.
    sql.execute(
        "CREATE FUNCTION reject_provision_login() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
           IF (SELECT count(*) FROM entries WHERE is_root = 1) <> TG_ARGV[0]::bigint + 1 THEN
             RAISE EXCEPTION 'provision login insert did not follow genesis';
           END IF;
           RAISE EXCEPTION 'injected provision login insert failure after genesis';
         END;
         $$",
    )
    .await
    .unwrap();
    // SAFETY: only the observed integer root count is interpolated.
    sql.execute(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER provision_login_fault BEFORE INSERT ON local_accounts
         FOR EACH ROW WHEN (NEW.name = 'login:newbie')
         EXECUTE FUNCTION reject_provision_login('{roots}')"
    )))
    .await
    .unwrap();

    let err = owner
        .admin()
        .await
        .unwrap()
        .create_account(NewAccount::passwordless("newbie"))
        .await
        .expect_err("the PostgreSQL trigger must reject the login insert");
    assert!(
        matches!(err, Error::Backend(ref err) if matches!(
            err.as_ref(),
            BackendError::SqlxError { source: Some(sqlx::Error::Database(source)), .. }
                if source.message() == "injected provision login insert failure after genesis"
        )),
        "expected the login insert to reach the trigger after genesis, got {err:?}"
    );
    drop(owner);
    drop(instance);

    let instance = reopen(&url, &schema).await;
    let after = Persisted::read(&mut sql).await;
    assert_eq!(after.entries, before.entries, "raw entries changed");
    assert_eq!(
        after.verified_tips, before.verified_tips,
        "verified frontier changed"
    );
    assert!(
        after.local_rows == before.local_rows,
        "login or state rows changed"
    );

    sql.execute("DROP TRIGGER provision_login_fault ON local_accounts")
        .await
        .unwrap();
    let login_id = {
        let owner = instance.login_account("owner", "").await.unwrap();
        owner
            .admin()
            .await
            .unwrap()
            .create_account(NewAccount::passwordless("newbie"))
            .await
            .unwrap()
    };
    let control = Persisted::read(&mut sql).await;
    let state = format!("account-state:{login_id}");
    assert!(
        control.local_rows.iter().any(|(name, _)| name == &state),
        "successful provisioning did not reserve state before first login"
    );
    drop(instance);

    let instance = reopen(&url, &schema).await;
    let newcomer = instance.login_account("newbie", "").await.unwrap();
    assert_eq!(newcomer.login_id(), login_id);
    let root = newcomer.account().id().to_string();
    assert!(
        control.verified_tips.contains(&(root.clone(), root)),
        "the login must point to a genesis verified before first login"
    );
    newcomer.account().get_name().await.unwrap();
}

#[tokio::test]
async fn provision_postgres_cancel_prepared_install_and_reconcile() {
    if std::env::var("TEST_BACKEND").as_deref() != Ok("postgres") {
        return;
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let url = std::env::var("TEST_POSTGRES_URL").unwrap();
        let schema = format!("provision_cancel_{}", uuid::Uuid::new_v4().simple());
        let backend = SqlxBackend::test_connect_postgres_schema(&url, schema.clone())
            .await
            .unwrap();
        let (instance, owner) = Instance::create_backend_with_clock(
            Box::new(backend),
            Arc::new(FixedClock::default()),
            NewAccount::passwordless("owner"),
        )
        .await
        .unwrap();

        let mut observer = PgConnection::connect(&url).await.unwrap();
        sqlx::query("SELECT set_config('search_path', $1, false)")
            .bind(&schema)
            .execute(&mut observer)
            .await
            .unwrap();
        let before = Persisted::read(&mut observer).await;
        let prepared = owner
            .admin()
            .await
            .unwrap()
            .prepare_account(NewAccount::passwordless("cancelled"))
            .await
            .unwrap();
        let intent = prepared.intent().clone();
        let root = intent.root.to_string();
        let state = format!("account-state:{}", intent.login_id);

        observer
            .execute("CREATE TABLE pause_provision_writer (n INTEGER)")
            .await
            .unwrap();
        // Establish that the writer can already see both genesis and login
        // before it blocks at the state insert.
        observer
            .execute(
                "CREATE FUNCTION pause_provision_state() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN
                   IF NOT EXISTS (SELECT 1 FROM entries WHERE id = TG_ARGV[0] AND is_root = 1)
                      OR NOT EXISTS (SELECT 1 FROM verified_tips
                                     WHERE tree_id = TG_ARGV[0] AND entry_id = TG_ARGV[0])
                      OR NOT EXISTS (SELECT 1 FROM local_accounts WHERE name = 'login:cancelled') THEN
                     RAISE EXCEPTION 'state insert did not follow verified genesis and login';
                   END IF;
                   PERFORM n FROM pause_provision_writer;
                   RETURN NEW;
                 END;
                 $$",
            )
            .await
            .unwrap();
        // SAFETY: the state name has a fixed prefix and a generated UUID; root is a CID.
        observer
            .execute(sqlx::AssertSqlSafe(format!(
                "CREATE TRIGGER pause_provision_state BEFORE INSERT ON local_accounts
                 FOR EACH ROW WHEN (NEW.name = '{state}')
                 EXECUTE FUNCTION pause_provision_state('{root}')"
            )))
            .await
            .unwrap();

        let mut blocker = PgConnection::connect(&url).await.unwrap();
        sqlx::query("SELECT set_config('search_path', $1, false)")
            .bind(&schema)
            .execute(&mut blocker)
            .await
            .unwrap();
        let mut lock = blocker.begin().await.unwrap();
        lock.execute("LOCK TABLE pause_provision_writer IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();

        let mut caller = tokio::spawn(async move {
            owner
                .admin()
                .await
                .unwrap()
                .install_prepared(prepared)
                .await
        });
        let waiting = async {
            loop {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks
                     WHERE relation = 'pause_provision_writer'::regclass AND NOT granted
                       AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))",
                )
                .fetch_one(&mut observer)
                .await
                .unwrap();
                if blocked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            result = &mut caller => panic!("install finished before reaching the pause: {result:?}"),
            () = waiting => {}
        }

        let paused = Persisted::read(&mut observer).await;
        assert_eq!(paused.entries, before.entries, "raw genesis leaked");
        assert_eq!(
            paused.verified_tips, before.verified_tips,
            "verified genesis leaked"
        );
        assert!(
            paused.local_rows == before.local_rows,
            "login or state leaked"
        );

        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        lock.rollback().await.unwrap();
        instance.drain_login_installations().await.unwrap();
        drop(instance);

        let instance = reopen(&url, &schema).await;
        // First login can do its own writes. Check what survived before it runs.
        let durable = Persisted::read(&mut observer).await;
        assert!(
            durable
                .entries
                .contains(&(root.clone(), 1, VerificationStatus::Verified.as_db_int())),
            "missing durable verified genesis"
        );
        assert!(
            durable.verified_tips.contains(&(root.clone(), root)),
            "missing durable genesis tip"
        );
        for name in ["login:cancelled", state.as_str()] {
            assert!(
                durable.local_rows.iter().any(|(row, _)| row == name),
                "missing durable row {name}"
            );
        }
        let session = intent.login(&instance, "").await.unwrap();
        assert_eq!(session.login_id(), intent.login_id.as_str());
        assert_eq!(session.account().id(), &intent.root);
    })
    .await
    .expect("prepared PostgreSQL installation cancellation timed out");
}
