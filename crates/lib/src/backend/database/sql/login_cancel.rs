//! Drop a caller while a real pool writer waits behind another transaction.
use std::time::Duration;

use super::{BackendImpl, DbKind, SqlxBackend};
use crate::{ID, account::KeyStorage, auth::crypto::PrivateKey};

fn login() -> Vec<u8> {
    let key = PrivateKey::generate();
    let id = ID::from_bytes("cancel");
    serde_json::to_vec(&serde_json::json!({
        "login_id": "test", "info": {
            "username":"cancel", "user_database_id": id,
            "credentials": {
                "root_key_id":key.public_key(),
                "bundle":KeyStorage::seal(&id,&[key],"").unwrap()
            },
            "created_at":0,"status":"Active"
        }
    }))
    .unwrap()
}

async fn cancel_behind_writer(db: &SqlxBackend) {
    let login = login();
    let mut blocker = db.pool().begin().await.unwrap();
    sqlx::query("INSERT INTO local_accounts (name,data) VALUES ('other',$1)")
        .bind(&b"opaque"[..])
        .execute(&mut *blocker)
        .await
        .unwrap();
    {
        let write = db.compare_exchange_local_account_record("login:cancel", None, &login);
        tokio::pin!(write);
        let blocked = async {
            loop {
                if db.kind == DbKind::Postgres {
                    let waiting: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pg_locks WHERE relation = 'local_accounts'::regclass AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())")
                        .fetch_one(&mut *blocker).await.unwrap();
                    if waiting != 0 {
                        break;
                    }
                } else if db.pool().size() as usize - db.pool().num_idle() >= 2 {
                    // SQLite has no pg_locks. Allow the checked-out worker to
                    // reach busy_timeout while we still hold the writer lock.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            result = &mut write => panic!("writer finished before blocker released: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(3), blocked) => result.unwrap(),
        }
    }
    blocker.rollback().await.unwrap();
    // A second login operation must drain behind the admitted one and see
    // its result, not start a nested transaction on a contaminated lease.
    let second = db.compare_exchange_local_account_record("login:cancel", None, b"stale");
    assert!(
        !tokio::time::timeout(Duration::from_secs(6), second)
            .await
            .unwrap()
            .unwrap()
    );
    assert!(
        db.local_account_record("login:cancel")
            .await
            .unwrap()
            .as_deref()
            == Some(login.as_slice())
    );
    assert!(
        db.local_account_record("account-state:test")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        db.compare_exchange_local_account_record("other", None, b"reused")
            .await
            .unwrap()
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn provision_sqlite_cancel_wait_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wait.db");
    cancel_behind_writer(&SqlxBackend::open_sqlite(&path).await.unwrap()).await;
    let db = SqlxBackend::open_sqlite(&path).await.unwrap();
    for key in ["login:cancel", "account-state:test", "other"] {
        assert!(db.local_account_record(key).await.unwrap().is_some());
    }
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn provision_postgres_cancel_lock_wait() {
    if std::env::var("TEST_BACKEND").as_deref() != Ok("postgres") {
        return;
    }
    let url = std::env::var("TEST_POSTGRES_URL").unwrap();
    cancel_behind_writer(&SqlxBackend::connect_postgres_isolated(&url).await.unwrap()).await;
}
