//! Typed rows and payload allowlist for the installation-local Account database.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    num::NonZeroU64,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, Error as _, MapAccess, Visitor},
};
use serde_json::value::RawValue;

use crate::{
    Entry, ID, Registered, Result,
    account::{Account, AccountError, IdentityStatus, SyncSettings},
    auth::{Permission, PublicKey, SigKey},
    constants::INDEX,
    store::Table,
};

mod session;
pub(in crate::account) use session::Rows;
pub(crate) use session::{inventory, probe, stage};

const KEYS: &str = "keys";
const SIGNER_MAPPINGS: &str = "signer_mappings";
pub(super) const TRACKED_DATABASES: &str = "tracked_databases";
const TRACKED_IDENTITIES: &str = "tracked_identities";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRow {
    key_id: PublicKey,
    display_name: Option<String>,
    created_at: i64,
    last_used: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignerMappingRow {
    database_id: ID,
    key_id: PublicKey,
    sigkey: Option<SigKey>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncRow {
    sync_enabled: bool,
    sync_on_commit: bool,
    interval_seconds: Option<NonZeroU64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrackedDatabaseRow {
    database_id: ID,
    key_id: PublicKey,
    sync_settings: SyncRow,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrackedIdentityRow {
    root_id: ID,
    status: IdentityStatus,
    key_id: PublicKey,
    requested_key_id: PublicKey,
    requested_permission: Permission,
    sync_settings: SyncRow,
}

fn invalid() -> crate::Error {
    AccountError::InvalidLocalState.into()
}

fn require(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or_else(invalid)
}

fn json<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

fn row<T: DeserializeOwned + Serialize>(text: &str) -> Result<T> {
    let row = json(text.as_bytes())?;
    // Reused types such as SigKey may ignore unknown members, including nested
    // ones. Check the complete typed shape without depending on JSON field order.
    let raw: serde_json::Value = json(text.as_bytes())?;
    require(serde_json::to_value(&row).map_err(|_| invalid())? == raw)?;
    Ok(row)
}

// A normal Doc decode can discard unknown fields and duplicate keys. Inspect
// the raw non-atomic v0 wire shape before any Table projection or CRDT merge.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delta<'a> {
    #[serde(borrow, deserialize_with = "unique_children")]
    children: HashMap<String, &'a RawValue>,
}

fn unique_children<'de, D>(
    deserializer: D,
) -> std::result::Result<HashMap<String, &'de RawValue>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Children;
    impl<'de> Visitor<'de> for Children {
        type Value = HashMap<String, &'de RawValue>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("unique Doc children")
        }

        fn visit_map<M: MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut children = HashMap::new();
            while let Some((name, value)) = map.next_entry()? {
                if children.insert(name, value).is_some() {
                    return Err(M::Error::custom("duplicate Doc child"));
                }
            }
            Ok(children)
        }
    }
    deserializer.deserialize_map(Children)
}

impl<'a> Delta<'a> {
    fn decode(bytes: &'a [u8]) -> Result<Self> {
        // Serde also accepts positional arrays for structs; Doc never writes one.
        require(bytes.trim_ascii_start().starts_with(b"{"))?;
        json(bytes)
    }
}

#[derive(Deserialize)]
enum DeltaValue<'a> {
    Text(String),
    Doc(#[serde(borrow)] &'a RawValue),
}

fn is_table(store: &str) -> bool {
    matches!(
        store,
        KEYS | SIGNER_MAPPINGS | TRACKED_DATABASES | TRACKED_IDENTITIES
    )
}

fn registration(raw: &RawValue) -> Result<()> {
    let DeltaValue::Doc(raw) = json(raw.get().as_bytes())? else {
        return Err(invalid());
    };
    let fields = Delta::decode(raw.get().as_bytes())?.children;
    require(fields.len() == 2)?;
    let field =
        |name: &str| json::<DeltaValue<'_>>(fields.get(name).ok_or_else(invalid)?.get().as_bytes());
    let DeltaValue::Text(kind) = field("type")? else {
        return Err(invalid());
    };
    let DeltaValue::Doc(config) = field("config")? else {
        return Err(invalid());
    };
    require(
        kind == Table::<KeyRow>::type_id()
            && Delta::decode(config.get().as_bytes())?.children.is_empty(),
    )
}

fn database_key(key: &str) -> Result<ID> {
    let id = ID::parse(key).map_err(|_| invalid())?;
    require(!id.is_empty() && id.to_string() == key)?;
    Ok(id)
}

fn public_key(key: &str) -> Result<()> {
    let parsed = PublicKey::from_prefixed_string(key).map_err(|_| invalid())?;
    require(parsed.to_string() == key)
}

fn validate_key(store: &str, key: &str) -> Result<()> {
    match store {
        KEYS => public_key(key),
        SIGNER_MAPPINGS => {
            // CID strings contain no colons. The remainder is the whole prefixed
            // public key, so this pair is unambiguous and is one Doc path segment.
            let (target, key) = key.split_once(':').ok_or_else(invalid)?;
            database_key(target)?;
            public_key(key)
        }
        TRACKED_DATABASES => database_key(key).map(|_| ()),
        TRACKED_IDENTITIES => Account::validate_reference_name(store, key).map_err(|_| invalid()),
        _ => Err(invalid()),
    }
}

fn validate_row(store: &str, key: &str, raw: &RawValue) -> Result<()> {
    validate_key(store, key)?;
    if raw.get() == r#""Deleted""# {
        return Ok(());
    }
    let DeltaValue::Text(text) = json(raw.get().as_bytes())? else {
        return Err(invalid());
    };
    match store {
        KEYS => require(row::<KeyRow>(&text)?.key_id.to_string() == key),
        SIGNER_MAPPINGS => {
            let row: SignerMappingRow = row(&text)?;
            require(format!("{}:{}", row.database_id, row.key_id) == key)?;
            row.validate()
        }
        TRACKED_DATABASES => {
            require(row::<TrackedDatabaseRow>(&text)?.database_id.to_string() == key)
        }
        TRACKED_IDENTITIES => require(!row::<TrackedIdentityRow>(&text)?.root_id.is_empty()),
        _ => Err(invalid()),
    }
}

impl SignerMappingRow {
    fn validate(&self) -> Result<()> {
        if let Some(identity) = &self.sigkey {
            require(
                identity
                    .hint()
                    .pubkey
                    .as_ref()
                    .is_none_or(|id| id == &self.key_id),
            )?;
        }
        if let Some(SigKey::Delegation { path, .. }) = &self.sigkey {
            require(
                !path.is_empty()
                    && path.iter().all(|step| {
                        !step.tree.is_empty() && step.tips.iter().all(|tip| !tip.is_empty())
                    }),
            )?;
        }
        Ok(())
    }
}

impl From<SyncRow> for SyncSettings {
    fn from(sync: SyncRow) -> Self {
        Self {
            sync_enabled: sync.sync_enabled,
            sync_on_commit: sync.sync_on_commit,
            interval_seconds: sync.interval_seconds.map(NonZeroU64::get),
            properties: Default::default(),
        }
    }
}

pub(super) fn policy(
    tracked: &crate::crdt::Doc,
    readable: bool,
) -> Result<BTreeMap<ID, SyncSettings>> {
    tracked
        .keys()
        .map(|key| {
            let id = database_key(key)?;
            if !readable {
                return Ok((id, SyncSettings::disabled()));
            }
            let text = tracked.get_as::<String>(key).ok_or_else(invalid)?;
            let row: TrackedDatabaseRow = row(&text)?;
            require(row.database_id == id)?;
            Ok((id, row.sync_settings.into()))
        })
        .collect()
}

pub(super) fn validate(entry: &Entry) -> Result<()> {
    let names = entry.subtrees();
    let stores: HashSet<_> = names.iter().map(String::as_str).collect();
    require(stores.len() == names.len())?;

    let registrations = if stores.contains(INDEX) {
        let delta = Delta::decode(entry.data(INDEX).map_err(|_| invalid())?)?;
        require(!delta.children.is_empty())?;
        for (name, raw) in &delta.children {
            require(is_table(name) && stores.contains(name.as_str()))?;
            registration(raw)?;
        }
        delta.children
    } else {
        Default::default()
    };

    for store in stores.into_iter().filter(|name| *name != INDEX) {
        require(is_table(store))?;
        match entry.data(store) {
            Ok(raw) => {
                let delta = Delta::decode(raw)?;
                require(!delta.children.is_empty())?;
                for (key, raw) in delta.children {
                    validate_row(store, &key, raw)?;
                }
            }
            // Registering an empty Table emits a subtree node with no payload.
            Err(_) => require(registrations.contains_key(store))?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Transaction, store::StoreError};

    async fn read_and_delete<T>(tx: &Transaction, store: &str, key: &str, expected: T) -> Result<()>
    where
        T: Serialize + DeserializeOwned + Clone + Send + Sync + fmt::Debug + PartialEq,
    {
        let table = tx.get_store::<Table<T>>(store).await?;
        assert_eq!(table.get(key).await?, expected);
        table.stage_delete(key)
    }

    async fn assert_deleted<T>(tx: &Transaction, store: &str, key: &str) -> Result<()>
    where
        T: Serialize + DeserializeOwned + Clone + Send + Sync,
    {
        let table = tx.get_store::<Table<T>>(store).await?;
        assert!(matches!(table.get(key).await, Err(crate::Error::Store(err))
            if matches!(err.as_ref(), StoreError::KeyNotFound { store: s, key: k }
                if s == store && k == key)));
        Ok(())
    }

    #[tokio::test]
    async fn typed_tables_roundtrip() -> Result<()> {
        let (instance, signer, _) = super::super::tests::fixture().await?;
        let target = signer.account_id().clone();
        let key_id = signer.key_id();
        let key = key_id.to_string();
        let database_key = target.to_string();
        let mapping_key = format!("{target}:{key_id}");
        let name = "work";
        let sync = SyncRow {
            sync_enabled: true,
            sync_on_commit: false,
            interval_seconds: NonZeroU64::new(60),
        };
        let key_row = KeyRow {
            key_id: key_id.clone(),
            display_name: Some("Work key".into()),
            created_at: 42,
            last_used: None,
        };
        let mapping = SignerMappingRow {
            database_id: target.clone(),
            key_id: key_id.clone(),
            sigkey: Some(SigKey::from_name("work")),
        };
        let tracked_db = TrackedDatabaseRow {
            database_id: target.clone(),
            key_id: key_id.clone(),
            sync_settings: sync.clone(),
        };
        let identity = TrackedIdentityRow {
            root_id: target,
            status: IdentityStatus::Pending,
            key_id: key_id.clone(),
            requested_key_id: key_id,
            requested_permission: Permission::Write(0),
            sync_settings: sync,
        };

        let tx = super::super::transaction(&instance, &signer).await?;
        tx.get_store::<Table<KeyRow>>(KEYS)
            .await?
            .set(&key, key_row.clone())
            .await?;
        tx.get_store::<Table<SignerMappingRow>>(SIGNER_MAPPINGS)
            .await?
            .set(&mapping_key, mapping.clone())
            .await?;
        tx.get_store::<Table<TrackedDatabaseRow>>(TRACKED_DATABASES)
            .await?
            .set(&database_key, tracked_db.clone())
            .await?;
        tx.get_store::<Table<TrackedIdentityRow>>(TRACKED_IDENTITIES)
            .await?
            .set(name, identity.clone())
            .await?;
        tx.commit().await?;

        let tx = super::super::transaction(&instance, &signer).await?;
        // A failed point read must propagate, not stage a deletion or report
        // absence. The correctly typed row is still present in this transaction.
        assert!(matches!(read_and_delete(&tx, KEYS, &key, false).await,
            Err(crate::Error::Store(error)) if matches!(*error, StoreError::DeserializationFailed { .. })));
        read_and_delete(&tx, KEYS, &key, key_row).await?;
        read_and_delete(&tx, SIGNER_MAPPINGS, &mapping_key, mapping).await?;
        read_and_delete(&tx, TRACKED_DATABASES, &database_key, tracked_db).await?;
        read_and_delete(&tx, TRACKED_IDENTITIES, name, identity).await?;
        tx.commit().await?;

        let tx = super::super::transaction(&instance, &signer).await?;
        assert_deleted::<KeyRow>(&tx, KEYS, &key).await?;
        assert_deleted::<SignerMappingRow>(&tx, SIGNER_MAPPINGS, &mapping_key).await?;
        assert_deleted::<TrackedDatabaseRow>(&tx, TRACKED_DATABASES, &database_key).await?;
        assert_deleted::<TrackedIdentityRow>(&tx, TRACKED_IDENTITIES, name).await?;
        Ok(())
    }

    #[tokio::test]
    async fn session_rows_repair_missing_description() -> Result<()> {
        use crate::account::{AccountKey, TrackedDatabase, TrackedIdentity};

        let (instance, signer, _) = super::super::tests::fixture().await?;
        let target = signer.account_id().clone();
        let held = signer.key_id();
        let unknown = PublicKey::random();
        let tx = super::super::transaction(&instance, &signer).await?;
        let mappings = tx
            .get_store::<Table<SignerMappingRow>>(SIGNER_MAPPINGS)
            .await?;
        for key_id in [&held, &unknown] {
            mappings
                .set(
                    format!("{target}:{key_id}"),
                    SignerMappingRow {
                        database_id: target.clone(),
                        key_id: key_id.clone(),
                        sigkey: None,
                    },
                )
                .await?;
        }
        tx.commit().await?;

        let tx = super::super::transaction(&instance, &signer).await?;
        let before = inventory(&tx).await?;
        assert!(before.keys.is_empty());
        assert!(before.credentials.is_none());
        assert!(before.last_login.is_none());
        let point = probe(&tx, &target, std::slice::from_ref(&held)).await?;
        assert!(point.keys.is_empty());
        let mut after = before.clone();
        after.keys.insert(
            held.to_string(),
            AccountKey {
                key_id: held.clone(),
                display_name: Some("repaired".into()),
                created_at: 42,
                last_used: Some(43),
                is_default: true,
                database_sigkeys: HashMap::new(),
            },
        );
        let sync = SyncSettings::enabled().with_interval(60);
        after.databases.insert(
            target.to_string(),
            TrackedDatabase {
                database_id: target.clone(),
                key_id: held.clone(),
                sync_settings: sync.clone(),
            },
        );
        after.identities.insert(
            "work".into(),
            TrackedIdentity {
                root_id: target.clone(),
                status: IdentityStatus::Pending,
                key_id: held.clone(),
                requested_key_id: held.clone(),
                requested_permission: Permission::Write(0),
                sync_settings: sync,
            },
        );
        assert!(!stage(&tx, &before, &before).await?);
        assert!(stage(&tx, &before, &after).await?);
        let commit = tx.commit().await?;
        assert!(!instance.get(&commit).await?.in_subtree(SIGNER_MAPPINGS));

        let tx = super::super::transaction(&instance, &signer).await?;
        let state = inventory(&tx).await?;
        assert_eq!(state.keys.len(), 1);
        let key = &state.keys[&held.to_string()];
        assert_eq!(key.display_name.as_deref(), Some("repaired"));
        assert_eq!(key.database_sigkeys.get(&target), Some(&None));
        assert!(!key.is_default);
        let point = probe(&tx, &target, &[held, unknown]).await?;
        assert_eq!(point.keys.len(), 1);
        assert_eq!(state.databases, after.databases);
        assert_eq!(state.identities, after.identities);
        Ok(())
    }

    #[test]
    fn denied_policy_does_not_decode_row_payload() -> Result<()> {
        let target = ID::from_dagcbor_bytes(b"target");
        let mut entries = crate::crdt::Doc::new();
        entries.set(target.to_string(), "not a row");
        assert_eq!(
            policy(&entries, false)?,
            BTreeMap::from([(target, SyncSettings::disabled())])
        );
        assert!(policy(&entries, true).is_err());
        Ok(())
    }

    #[test]
    fn rejects_data_outside_the_row_schema() -> Result<()> {
        use serde_json::json;

        let target = ID::from_dagcbor_bytes(b"target");
        let key = PublicKey::random();
        let mapping = json!({
            "database_id": target,
            "key_id": key,
            "sigkey": {"Direct": {"hint": {"name": "work", "credentials": "secret"}}},
        });
        let tracking = json!({
            "database_id": target,
            "key_id": key,
            "sync_settings": {
                "sync_enabled": true, "sync_on_commit": false, "interval_seconds": null,
                "properties": {"password": "secret"},
            },
        });
        let delta = |key: String, row: serde_json::Value| {
            json!({"children": {(key): {"Text": row.to_string()}}}).to_string()
        };
        for (store, raw) in [
            (SIGNER_MAPPINGS, delta(format!("{target}:{key}"), mapping)),
            (TRACKED_DATABASES, delta(target.to_string(), tracking)),
            (
                TRACKED_IDENTITIES,
                r#"{"children":{"a.b":"Deleted"}}"#.into(),
            ),
            (
                TRACKED_IDENTITIES,
                r#"{"children":{"a":{"Text":"secret"},"a":"Deleted"}}"#.into(),
            ),
            (
                INDEX,
                json!({"children": {(KEYS): {"Doc": {"children": {
                    "type": {"Text": Table::<KeyRow>::type_id()},
                    "config": {"Doc": {"children": {"credentials": "Deleted"}}},
                }}}}})
                .to_string(),
            ),
            ("credentials", r#"{"children":{"a":"Deleted"}}"#.into()),
        ] {
            let mut builder = Entry::builder(target.clone())
                .add_parent(target.clone())
                .set_subtree_data(store, raw.into_bytes());
            if store == INDEX {
                builder.set_subtree_parents_mut(KEYS, Vec::new());
            }
            let entry = builder.build()?;
            assert!(
                matches!(validate(&entry), Err(crate::Error::Account(err))
                    if matches!(*err, AccountError::InvalidLocalState)),
                "accepted {store}"
            );
        }
        Ok(())
    }
}
