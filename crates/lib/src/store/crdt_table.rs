//! Whole-state tables. All reads and writes may cost O(total state).

use std::marker::PhantomData;

use async_trait::async_trait;
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

use super::{
    Registered, Store, StoreStateModel, StructuredStore,
    schema::{RowOperation, RowSchema, StructuredState, StructuredType, invalid},
};
use crate::{
    Result, Transaction,
    crdt::{CRDT, Codec, Doc, Lww, Map},
};

/// The Type owns its row grammar. Contributions are bare logical maps.
#[doc(hidden)]
pub struct Rows<V>(PhantomData<fn() -> V>);

impl<V: RowOperation> StructuredType for Rows<V> {
    const TYPE_ID: &'static str = "table:v0.1";
    type Data = Map<String, V>;

    fn fixed_grammar() -> Option<Doc> {
        let mut config = Doc::new();
        config.set("operation", V::OPERATION_ID);
        config.set("schema", V::Schema::SCHEMA_ID);
        Some(config)
    }

    fn grammar(configs: &[Doc]) -> Result<Doc> {
        if V::OPERATION_ID.is_empty()
            || V::Schema::SCHEMA_ID.is_empty()
            || configs.is_empty()
            || configs.iter().any(|config| {
                config.get("operation").and_then(|v| v.as_text()) != Some(V::OPERATION_ID)
                    || config.get("schema").and_then(|v| v.as_text()) != Some(V::Schema::SCHEMA_ID)
            })
        {
            return Err(invalid("incompatible Table row operation or schema"));
        }
        Ok(Self::fixed_grammar().unwrap())
    }
}

/// An opt-in, whole-state map of ordered operations. Keys are literal UTF-8,
/// including empty strings and dots. Deletion, if any, belongs to `V`.
/// Reads and writes can cost O(total state), unlike the bounded legacy Table.
pub struct CrdtTable<V: RowOperation>(StructuredStore<Rows<V>>);

/// Full-row replacement. Only this facade hides NoOp and Delete operations.
pub type LwwTable<T> = CrdtTable<Lww<T>>;

impl<V: RowOperation> Clone for CrdtTable<V> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<V: RowOperation> Registered for CrdtTable<V> {
    fn type_id() -> &'static str {
        Rows::<V>::TYPE_ID
    }
}

#[async_trait]
impl<V: RowOperation> Store for CrdtTable<V> {
    type Data = StructuredState<Rows<V>>;

    fn state_model() -> StoreStateModel<Self::Data> {
        StructuredStore::<Rows<V>>::state_model()
    }

    fn uses_structured_history() -> bool {
        true
    }

    fn default_config() -> Doc {
        StructuredStore::<Rows<V>>::default_config()
    }

    async fn register(txn: &Transaction, name: String) -> Result<Self> {
        StructuredStore::register(txn, name).await.map(Self)
    }

    async fn load(txn: &Transaction, name: String) -> Result<Self> {
        StructuredStore::load(txn, name).await.map(Self)
    }

    fn name(&self) -> &str {
        self.0.name()
    }
    fn transaction(&self) -> &Transaction {
        self.0.transaction()
    }
    fn local_data(&self) -> Result<Option<Self::Data>> {
        self.0.local_data()
    }
    async fn set_config(&self, config: Doc) -> Result<()> {
        Rows::<V>::grammar(std::slice::from_ref(&config))?;
        self.0.set_config(config).await
    }
}

impl<V: RowOperation> CrdtTable<V> {
    async fn update<R>(
        &self,
        key: String,
        value: V,
        inspect: impl FnOnce(Option<&V>) -> R,
    ) -> Result<R> {
        let mut delta = Map::new();
        delta.insert(key.clone(), value);
        self.0
            .apply_inspecting(delta, |history, staged, delta| {
                let overlay = match staged {
                    Some(previous) => history.merge(previous)?,
                    None => history.clone(),
                };
                // Applying the next operation to the visible overlay and replaying
                // the summarized delta must both succeed before staging changes.
                let next = overlay.merge(delta)?;
                StructuredState::<Rows<V>>::decode(&next.encode()?)?;
                Ok(inspect(overlay.value().and_then(|rows| rows.get(&key))))
            })
            .await
    }

    /// Compose a row operation after earlier operations in this transaction.
    pub async fn apply(&self, key: impl Into<String>, value: V) -> Result<()> {
        self.update(key.into(), value, |_| ()).await
    }

    /// Read the operation, including any retained markers.
    pub async fn get_value(&self, key: &str) -> Result<Option<V>> {
        Ok(self
            .0
            .read()
            .await?
            .value()
            .and_then(|rows| rows.get(key))
            .cloned())
    }

    /// All operations in ascending literal key order.
    pub async fn scan_values(&self) -> Result<Vec<(String, V)>> {
        let rows = self.0.read().await?.into_value();
        Ok(rows.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
    }
}

impl<T: RowSchema + Clone + Serialize + DeserializeOwned + Send + Sync + 'static> LwwTable<T> {
    /// Replace the entire payload without invoking a payload merge.
    pub async fn set(&self, key: impl Into<String>, value: T) -> Result<()> {
        self.apply(key, Lww::Set(value)).await
    }

    /// Return only a visible value.
    pub async fn get(&self, key: &str) -> Result<Option<T>> {
        Ok(match self.get_value(key).await? {
            Some(Lww::Set(value)) => Some(value),
            _ => None,
        })
    }

    /// Always stage a tombstone. Report whether a value was visible before it.
    pub async fn delete(&self, key: impl Into<String>) -> Result<bool> {
        self.update(key.into(), Lww::Delete, |old| {
            matches!(old, Some(Lww::Set(_)))
        })
        .await
    }

    /// Set a complete payload under a fresh UUID key.
    pub async fn insert(&self, value: T) -> Result<String> {
        let key = Uuid::new_v4().to_string();
        self.set(&key, value).await?;
        Ok(key)
    }

    /// Visible payloads in ascending literal key order.
    pub async fn scan(&self) -> Result<Vec<(String, T)>> {
        Ok(self
            .scan_values()
            .await?
            .into_iter()
            .filter_map(|(key, op)| match op {
                Lww::Set(value) => Some((key, value)),
                _ => None,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_markers_require_the_payload_schema_even_without_a_payload() {
        let mut rows = Map::new();
        rows.insert(String::new(), Lww::Delete);
        let cached = StructuredState::<Rows<Lww<String>>>::new(rows)
            .encode_cached()
            .unwrap();
        assert!(StructuredState::<Rows<Lww<String>>>::decode_cached(&cached).is_ok());
        assert!(StructuredState::<Rows<Lww<Doc>>>::decode_cached(&cached).is_err());
    }
}
