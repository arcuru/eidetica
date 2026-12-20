//! Conformance of the trusted native login writer, independent of entry installation.

use std::sync::Arc;

use eidetica::{
    Error, FixedClock, ID, Instance, NewAccount, Result,
    account::{AccountError, AccountInfo, AccountStatus, CredentialBundle, KeyStorage},
    auth::crypto::PrivateKey,
    backend::{BackendImpl, SplitBackend, database::InMemory},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Barrier;

use super::helpers::test_backend;

const LOGIN: &str = "login:owner";
const STATE: &str = "account-state:opaque-owner";

#[derive(Clone, Deserialize, Serialize)]
struct LoginRecord {
    login_id: String,
    info: AccountInfo,
}

impl LoginRecord {
    fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap()
    }

    fn renamed(&self, name: &str) -> Self {
        let mut login = self.clone();
        login.info.username = name.to_owned();
        login
    }

    fn rewrap(&mut self, key: PrivateKey) {
        self.info.credentials.root_key_id = key.public_key();
        self.info.credentials.bundle = KeyStorage::Encrypted {
            bundle: CredentialBundle::seal(&self.info.account_id, &[key], "synthetic").unwrap(),
        };
    }
}

async fn owner_login() -> (LoginRecord, PrivateKey) {
    // Get a real envelope from a disposable owner on a separate backend.
    let (instance, owner) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        Arc::new(FixedClock::default()),
        NewAccount::passwordless("owner"),
    )
    .await
    .unwrap();
    let engine = instance.backend().local_engine().unwrap();
    let bytes = engine.local_account_record(LOGIN).await.unwrap().unwrap();
    let mut record: LoginRecord = serde_json::from_slice(&bytes).unwrap();
    let key = owner
        .get_signing_key(&record.info.credentials.root_key_id)
        .unwrap();
    record.login_id = "opaque-owner".to_owned();
    (record, key)
}

async fn provision_backends() -> [Box<dyn BackendImpl>; 2] {
    [
        test_backend().await,
        Box::new(SplitBackend::new(
            test_backend().await,
            Box::new(InMemory::new()),
        )),
    ]
}

async fn assert_record(backend: &dyn BackendImpl, name: &str, expected: Option<&[u8]>) {
    assert!(
        backend.local_account_record(name).await.unwrap().as_deref() == expected,
        "unexpected stored bytes for {name}"
    );
}

async fn assert_names(backend: &dyn BackendImpl, expected: &[&str]) {
    let mut names = backend.local_account_names().await.unwrap();
    names.sort_unstable();
    assert_eq!(names, expected);
}

async fn cas(
    backend: &dyn BackendImpl,
    name: &str,
    expected: Option<&[u8]>,
    replacement: &[u8],
) -> Result<bool> {
    backend
        .compare_exchange_local_account_record(name, expected, replacement)
        .await
}

fn assert_invalid(result: Result<bool>, case: &str) {
    let outcome = match result {
        Err(Error::Account(err)) if matches!(*err, AccountError::InvalidLocalState) => return,
        Ok(true) => "accepted",
        Ok(false) => "stale CAS",
        Err(_) => "unexpected error",
    };
    panic!("{case}: expected InvalidLocalState, got {outcome}");
}

async fn assert_reservation(backend: &dyn BackendImpl, name: &str) {
    let bytes = backend
        .local_account_record(name)
        .await
        .unwrap()
        .expect("missing login state reservation");
    let state: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        state,
        json!({"credentials": null, "keys": {}, "last_login": null, "databases": {}})
    );
}

#[tokio::test]
async fn provision_raw_stale_cas_does_not_validate_proposal() {
    let (owner, _) = owner_login().await;
    let bytes = owner.bytes();
    for backend in provision_backends().await {
        assert!(cas(&*backend, LOGIN, None, &bytes).await.unwrap());
        let state = backend.local_account_record(STATE).await.unwrap();
        for (name, expected) in [
            (LOGIN, None),
            (LOGIN, Some(b"stale".as_slice())),
            ("login:missing", Some(bytes.as_slice())),
        ] {
            assert!(!cas(&*backend, name, expected, b"{").await.unwrap());
        }
        assert_record(&*backend, LOGIN, Some(&bytes)).await;
        assert_record(&*backend, STATE, state.as_deref()).await;
        let expected = if state.is_some() {
            &[STATE, LOGIN][..]
        } else {
            &[LOGIN][..]
        };
        assert_names(&*backend, expected).await;
    }
}

#[tokio::test]
async fn provision_raw_rejects_invalid_proposals_without_reserving() {
    let (owner, _) = owner_login().await;
    let mut bad_envelope = serde_json::to_value(&owner).unwrap();
    bad_envelope["info"]["credentials"]["bundle"]["bundle"]["nonce"] = json!([]);
    let with_id = |id: &str| {
        let mut record = owner.clone();
        record.login_id = id.to_owned();
        record.bytes()
    };
    let cases = [
        ("malformed JSON", b"{".to_vec()),
        (
            "invalid envelope nonce",
            serde_json::to_vec(&bad_envelope).unwrap(),
        ),
        ("wrong username", owner.renamed("other").bytes()),
        ("empty ID", with_id("")),
        ("reserved prefix", with_id("signer:")),
        ("reserved scope", with_id("signer:reserved")),
    ];
    for backend in provision_backends().await {
        for (case, bytes) in &cases {
            assert_invalid(cas(&*backend, LOGIN, None, bytes).await, case);
            assert_names(&*backend, &[]).await;
        }
    }
}

#[tokio::test]
async fn provision_raw_rejects_duplicate_id_for_disabled_and_locked_logins() {
    let (mut owner, _) = owner_login().await;
    let alias = owner.renamed("alias").bytes();
    for backend in provision_backends().await {
        let mut previous = None;
        for status in [AccountStatus::Disabled, AccountStatus::Locked] {
            owner.info.status = status;
            let bytes = owner.bytes();
            assert!(
                cas(&*backend, LOGIN, previous.as_deref(), &bytes)
                    .await
                    .unwrap()
            );
            let state = backend.local_account_record(STATE).await.unwrap();
            assert_invalid(
                cas(&*backend, "login:alias", None, &alias).await,
                "ID held by disabled/locked login",
            );
            assert_names(&*backend, &[STATE, LOGIN]).await;
            assert_record(&*backend, LOGIN, Some(&bytes)).await;
            assert_record(&*backend, STATE, state.as_deref()).await;
            previous = Some(bytes);
        }
    }
}

#[tokio::test]
async fn provision_raw_rejects_occupied_state_even_if_empty() {
    let (owner, _) = owner_login().await;
    let bytes = owner.bytes();
    for backend in provision_backends().await {
        for (expected, state) in [
            (None, b"".as_slice()),
            (Some(b"".as_slice()), b"{".as_slice()),
        ] {
            assert!(cas(&*backend, STATE, expected, state).await.unwrap());
            assert_invalid(cas(&*backend, LOGIN, None, &bytes).await, "occupied state");
            assert_names(&*backend, &[STATE]).await;
            assert_record(&*backend, STATE, Some(state)).await;
        }
    }
}

#[tokio::test]
async fn provision_raw_reserves_default_state_and_preserves_exact_login_bytes() {
    let (owner, _) = owner_login().await;
    let bytes = serde_json::to_vec_pretty(&owner).unwrap();
    for backend in provision_backends().await {
        assert!(cas(&*backend, LOGIN, None, &bytes).await.unwrap());
        assert_names(&*backend, &[STATE, LOGIN]).await;
        assert_record(&*backend, LOGIN, Some(&bytes)).await;
        assert_reservation(&*backend, STATE).await;
        assert!(
            !cas(&*backend, STATE, None, b"late state writer")
                .await
                .unwrap()
        );
        assert_reservation(&*backend, STATE).await;
    }
}

#[tokio::test]
async fn provision_raw_replacement_preserves_state_and_binding() {
    let (mut owner, key) = owner_login().await;
    let original = owner.bytes();
    owner.info.status = AccountStatus::Locked;
    owner.rewrap(key.clone());
    let replacement = serde_json::to_vec_pretty(&owner).unwrap();
    let mut new_id = owner.clone();
    new_id.login_id = "unused-id".to_owned();
    let mut new_root = owner.clone();
    new_root.info.account_id = ID::from_bytes("different account locator");
    new_root.rewrap(key);
    let mut new_key = owner.clone();
    new_key.rewrap(PrivateKey::generate());
    let invalid_replacements = [
        ("ID", new_id.bytes()),
        ("username", owner.renamed("other").bytes()),
        ("root", new_root.bytes()),
        ("key", new_key.bytes()),
        ("malformed replacement", b"{".to_vec()),
    ];
    let state = b"{ \"last_login\": 7, \"keys\": {}, \"databases\": {}, \"credentials\": null }";
    for backend in provision_backends().await {
        assert!(cas(&*backend, LOGIN, None, &original).await.unwrap());
        let reservation = backend.local_account_record(STATE).await.unwrap();
        assert!(
            cas(&*backend, STATE, reservation.as_deref(), state)
                .await
                .unwrap()
        );
        assert!(
            cas(&*backend, LOGIN, Some(&original), &replacement)
                .await
                .unwrap()
        );
        assert_record(&*backend, LOGIN, Some(&replacement)).await;
        assert_record(&*backend, STATE, Some(state)).await;
        for (case, bytes) in &invalid_replacements {
            assert_invalid(cas(&*backend, LOGIN, Some(&replacement), bytes).await, case);
            assert_names(&*backend, &[STATE, LOGIN]).await;
            assert_record(&*backend, LOGIN, Some(&replacement)).await;
            assert_record(&*backend, STATE, Some(state)).await;
        }
    }
}

async fn race(
    backend: Arc<dyn BackendImpl>,
    first: (&'static str, Vec<u8>),
    second: (&'static str, Vec<u8>),
) -> (Result<bool>, Result<bool>) {
    async fn writer(
        backend: Arc<dyn BackendImpl>,
        ready: Arc<Barrier>,
        (name, bytes): (&'static str, Vec<u8>),
    ) -> Result<bool> {
        ready.wait().await;
        cas(&*backend, name, None, &bytes).await
    }
    let ready = Arc::new(Barrier::new(2));
    let a = tokio::spawn(writer(backend.clone(), ready.clone(), first));
    let b = tokio::spawn(writer(backend, ready, second));
    let (a, b) = tokio::join!(a, b);
    (a.unwrap(), b.unwrap())
}

async fn assert_login_race(same_name: bool) {
    let (owner, _) = owner_login().await;
    let bytes = owner.bytes();
    let (other, other_name, other_state) = if same_name {
        let mut other = owner.clone();
        other.login_id = "other-id".to_owned();
        (other, LOGIN, "account-state:other-id")
    } else {
        (owner.renamed("alias"), "login:alias", STATE)
    };
    let other = other.bytes();
    for backend in provision_backends().await {
        let backend: Arc<dyn BackendImpl> = Arc::from(backend);
        let (a, b) = race(
            backend.clone(),
            (LOGIN, bytes.clone()),
            (other_name, other.clone()),
        )
        .await;
        let (winner, value, state, loser, loser_name, loser_state) = if matches!(a, Ok(true)) {
            (LOGIN, &bytes, STATE, b, other_name, other_state)
        } else {
            assert!(matches!(b, Ok(true)), "neither login won the race");
            (other_name, &other, other_state, a, LOGIN, STATE)
        };
        if same_name {
            assert!(!loser.unwrap(), "occupied name must be stale CAS");
            assert_record(&*backend, loser_state, None).await;
        } else {
            assert_invalid(loser, "racing duplicate ID");
            assert_record(&*backend, loser_name, None).await;
        }
        assert_names(&*backend, &[state, winner]).await;
        assert_record(&*backend, winner, Some(value)).await;
        assert_reservation(&*backend, state).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provision_raw_racing_names_have_one_winner() {
    assert_login_race(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provision_raw_racing_ids_have_one_winner() {
    assert_login_race(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provision_raw_races_an_absent_state_writer() {
    let (owner, _) = owner_login().await;
    let bytes = owner.bytes();
    let state = b"opaque state written by competitor";
    for backend in provision_backends().await {
        let backend: Arc<dyn BackendImpl> = Arc::from(backend);
        let (login, write) = race(
            backend.clone(),
            (LOGIN, bytes.clone()),
            (STATE, state.to_vec()),
        )
        .await;
        if write.unwrap() {
            assert_invalid(login, "state writer won");
            assert_names(&*backend, &[STATE]).await;
            assert_record(&*backend, STATE, Some(state)).await;
        } else {
            assert!(login.unwrap(), "state writer lost without a login winner");
            assert_names(&*backend, &[STATE, LOGIN]).await;
            assert_record(&*backend, LOGIN, Some(&bytes)).await;
            assert_reservation(&*backend, STATE).await;
        }
    }
}
