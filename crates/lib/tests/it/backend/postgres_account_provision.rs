//! Observe paired provisioning from outside the PostgreSQL writer transaction.

use std::{sync::Arc, time::Duration};

use eidetica::{
    Error, FixedClock, Instance, NewAccount,
    backend::{BackendError, database::SqlxBackend},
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
