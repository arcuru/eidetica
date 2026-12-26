//! Exercise the raw login CAS against native in-memory account records.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::InMemory;
use crate::{
    Error, Instance, NewAccount,
    account::{AccountError, AccountInfo, AccountStatus},
    backend::BackendImpl,
};

const CANDIDATE: &str = "login:candidate";
const STATE: &str = "account-state:candidate-id";

#[derive(Clone, Deserialize, Serialize)]
struct LoginRecord {
    login_id: String,
    info: AccountInfo,
}

impl LoginRecord {
    fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap()
    }

    fn named(&self, username: &str, id: &str, status: AccountStatus) -> Self {
        let mut record = self.clone();
        record.login_id = id.to_owned();
        record.info.username = username.to_owned();
        record.info.status = status;
        record
    }
}

async fn owner_login() -> LoginRecord {
    // Bootstrap on a separate backend to get the real credential envelope.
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

#[tokio::test]
async fn provision_in_memory_checks_all_login_history() {
    let db = InMemory::new();
    let owner = owner_login().await;
    let candidate = owner
        .named("candidate", "candidate-id", AccountStatus::Active)
        .bytes();
    let history = |db: &InMemory| {
        let inner = db.inner.read().unwrap();
        let mut hash = blake3::Hasher::new();
        for (name, bytes) in &inner.local_accounts {
            if name != CANDIDATE && name != STATE {
                hash.update(name.as_bytes()).update(bytes);
            }
        }
        hash.finalize()
    };
    let statuses = [
        AccountStatus::Active,
        AccountStatus::Disabled,
        AccountStatus::Locked,
    ];
    db.inner
        .write()
        .unwrap()
        .local_accounts
        .extend((0..16_385).map(|i| {
            let username = format!("history-{i:05}");
            let record = owner.named(&username, &username, statuses[i % statuses.len()].clone());
            (format!("login:{username}"), record.bytes())
        }));

    // This key sorts after the entire valid history. The duplicate ID is
    // shared by two historical rows, not by the proposed login.
    let late = owner.named("zz-late", "late-id", AccountStatus::Locked);
    let mut bad_credentials = serde_json::to_value(&late).unwrap();
    bad_credentials["info"]["credentials"] = Value::Null;
    for (case, bytes) in [
        ("truncated JSON", b"{".to_vec()),
        (
            "malformed credentials",
            serde_json::to_vec(&bad_credentials).unwrap(),
        ),
        (
            "username mismatch",
            late.named("wrong-name", "late-id", AccountStatus::Locked)
                .bytes(),
        ),
        (
            "unrelated duplicate ID",
            late.named("zz-late", "history-00001", AccountStatus::Locked)
                .bytes(),
        ),
    ] {
        db.inner
            .write()
            .unwrap()
            .local_accounts
            .insert("login:zz-late".into(), bytes);
        let before = history(&db);
        let result = db
            .compare_exchange_local_account_record(CANDIDATE, None, &candidate)
            .await;
        assert!(
            matches!(result, Err(Error::Account(ref error)) if matches!(**error, AccountError::InvalidLocalState)),
            "{case}: expected invalid local state, got {result:?}"
        );
        assert_eq!(history(&db), before, "{case}: account rows changed");
        let mut inner = db.inner.write().unwrap();
        assert!(!inner.local_accounts.contains_key(CANDIDATE));
        assert!(!inner.local_accounts.contains_key(STATE));
        inner.local_accounts.remove("login:zz-late");
    }

    let before = history(&db);
    assert!(
        db.compare_exchange_local_account_record(CANDIDATE, None, &candidate)
            .await
            .unwrap()
    );
    assert_eq!(history(&db), before);
    let inner = db.inner.read().unwrap();
    assert_eq!(inner.local_accounts.len(), 16_387);
    assert!(inner.local_accounts.get(CANDIDATE) == Some(&candidate));
    assert!(inner.local_accounts.contains_key(STATE));
}

#[tokio::test]
async fn provision_in_memory_restores_login_and_reservation() {
    let db = InMemory::new();
    let candidate = owner_login()
        .await
        .named("candidate", "candidate-id", AccountStatus::Active)
        .bytes();
    assert!(
        db.compare_exchange_local_account_record(CANDIDATE, None, &candidate)
            .await
            .unwrap()
    );
    let reservation = db.local_account_record(STATE).await.unwrap().unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&reservation).unwrap(),
        json!({"credentials": null, "keys": {}, "last_login": null, "databases": {}})
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("accounts.json");
    db.save_to_file(&path).unwrap();
    drop(db);
    let restored = InMemory::load_from_file(&path).await.unwrap();
    assert!(restored.local_account_record(CANDIDATE).await.unwrap() == Some(candidate));
    assert!(
        !restored
            .compare_exchange_local_account_record(STATE, None, b"late writer")
            .await
            .unwrap()
    );
    assert_eq!(
        restored.local_account_record(STATE).await.unwrap(),
        Some(reservation)
    );
}
