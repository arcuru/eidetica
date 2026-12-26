//! Registry for managing typed entries with metadata
//!
//! This module provides a high-level interface for managing registry subtrees,
//! which store entries with type identifiers and configuration data.
//! Used for the `_index` system subtree (store metadata) and other subtrees
//! that need the same typed configuration pattern.

use serde::{Deserialize, Serialize};

use crate::height::HeightStrategy;

/// Trait for types that can be registered in a Registry.
///
/// Provides a unique type identifier for runtime type checking. This trait
/// is implemented by both [`Store`](super::Store) types and
/// [`TransportConfig`](crate::sync::transports::TransportConfig) types.
///
/// # Example
///
/// ```
/// use eidetica::Registered;
///
/// struct MyType;
///
/// impl Registered for MyType {
///     fn type_id() -> &'static str {
///         "mytype:v0"
///     }
/// }
///
/// assert_eq!(MyType::type_id(), "mytype:v0");
/// assert!(MyType::supports_type_id("mytype:v0"));
/// assert!(!MyType::supports_type_id("other:v0"));
/// ```
pub trait Registered {
    /// Returns a unique identifier for this type.
    ///
    /// The format is typically `"name:version"` (e.g., `"docstore:v0"`, `"iroh:v0"`).
    fn type_id() -> &'static str;

    /// Check if this type supports loading from a stored type_id.
    ///
    /// Override this only when the implementation can load those stored
    /// formats. Accepting an older ID does not migrate the stored payload.
    ///
    /// # Example
    ///
    /// ```
    /// use eidetica::Registered;
    ///
    /// struct MyTypeV1;
    ///
    /// impl Registered for MyTypeV1 {
    ///     fn type_id() -> &'static str {
    ///         "mytype:v1"
    ///     }
    ///
    ///     fn supports_type_id(type_id: &str) -> bool {
    ///         // v1 can read both v0 and v1 data
    ///         type_id == "mytype:v0" || type_id == "mytype:v1"
    ///     }
    /// }
    ///
    /// assert_eq!(MyTypeV1::type_id(), "mytype:v1");
    /// assert!(MyTypeV1::supports_type_id("mytype:v0")); // Can read v0
    /// assert!(MyTypeV1::supports_type_id("mytype:v1")); // Can read v1
    /// assert!(!MyTypeV1::supports_type_id("other:v0")); // Cannot read other types
    /// ```
    fn supports_type_id(type_id: &str) -> bool {
        type_id == Self::type_id()
    }
}

use crate::{
    Result, Transaction,
    constants::INDEX,
    crdt::{Doc, doc},
    store::{DocStore, Store, StoreError},
};

/// Common settings for any subtree type.
///
/// These settings can be configured per-subtree via the `_index` registry.
/// Settings not specified here inherit from database-level defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtreeSettings {
    /// Height strategy override for this subtree.
    ///
    /// - `None`: Inherit from database-level strategy (subtree height omitted in entries)
    /// - `Some(strategy)`: Use independent height calculation for this subtree
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height_strategy: Option<HeightStrategy>,
}

impl SubtreeSettings {
    /// Check if all settings are at their default values.
    ///
    /// Used for serde `skip_serializing_if` to avoid storing empty settings.
    pub fn is_default(&self) -> bool {
        self.height_strategy.is_none()
    }
}

/// Metadata for a registry entry
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEntry {
    /// The type identifier (e.g., "docstore:v0", "iroh:v0")
    pub type_id: String,

    /// Type-specific configuration data as a [`Doc`]
    pub config: Doc,

    /// Common subtree settings
    pub settings: SubtreeSettings,
}

/// A registry that wraps a DocStore and provides specialized methods
/// for managing typed entries with metadata.
///
/// Registry provides a clean abstraction for storing entries with
/// `{ type, config }` structure. Used for:
/// - `_index` subtree: Store type metadata in databases
/// - `transports` subtree: Transport configuration in sync
pub struct Registry {
    /// The underlying DocStore
    inner: DocStore,
}

impl Registry {
    /// Create a new Registry for a specific subtree
    ///
    /// # Arguments
    /// * `transaction` - The transaction to operate within
    /// * `subtree_name` - The name of the subtree this registry manages
    ///
    /// # Returns
    /// A Result containing the Registry or an error if creation fails
    pub(crate) async fn new(
        transaction: &Transaction,
        subtree_name: impl Into<String>,
    ) -> Result<Self> {
        let name = subtree_name.into();
        // Initialize subtree parents before creating the store
        // This mirrors what get_store() does but avoids the recursive
        // get_store -> get_index -> Registry::new -> get_store cycle
        transaction.init_subtree_parents(&name).await?;
        // Create DocStore directly instead of going through get_store
        let inner = DocStore::load(transaction, name).await?;
        Ok(Self { inner })
    }

    /// Get metadata for a named entry, interpreting dots as path separators.
    ///
    /// # Arguments
    /// * `name` - The name of the entry to query
    ///
    /// # Returns
    /// The entry metadata if found, or an error if not registered
    pub async fn get_entry(&self, name: impl AsRef<str>) -> Result<RegistryEntry> {
        self.entry(name.as_ref(), false).await
    }

    /// Get metadata by literal name or legacy dotted path.
    ///
    /// Returns an error if both forms exist, neither exists, or either lookup
    /// fails for a reason other than absence.
    pub async fn get_resolved_entry(&self, name: impl AsRef<str>) -> Result<RegistryEntry> {
        self.resolve_entry(name.as_ref())
            .await
            .map(|(_, entry)| entry)
    }

    fn is_entry_not_found(&self, error: &crate::Error) -> bool {
        matches!(
            error,
            crate::Error::Store(e)
                if matches!(e.as_ref(), StoreError::KeyNotFound { store, .. } if store == self.inner.name())
        )
    }

    pub(crate) async fn check_registration_alias(&self, name: &str, literal: bool) -> Result<()> {
        if name.contains('.') {
            match self.entry(name, !literal).await {
                Ok(_) => {
                    return Err(StoreError::InvalidOperation {
                        store: name.into(),
                        operation: "register".into(),
                        reason: "the other registration form already occupies this Store name"
                            .into(),
                    }
                    .into());
                }
                Err(e) if self.is_entry_not_found(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Resolve a registration by either literal key or legacy dotted path.
    ///
    /// Returns `(is_literal, entry)`. For dotted names, refuses when both forms
    /// exist rather than silently choosing one.
    async fn resolve_entry(&self, name: &str) -> Result<(bool, RegistryEntry)> {
        if !name.contains('.') {
            return self.entry(name, true).await.map(|entry| (true, entry));
        }

        let literal = self.entry(name, true).await;
        let legacy = self.entry(name, false).await;

        match (literal, legacy) {
            (Ok(_), Ok(_)) => Err(StoreError::InvalidOperation {
                store: name.into(),
                operation: "resolve".into(),
                reason: "both literal and path registrations occupy this Store name".into(),
            }
            .into()),
            (Ok(entry), Err(e)) if self.is_entry_not_found(&e) => Ok((true, entry)),
            (Err(e), Ok(entry)) if self.is_entry_not_found(&e) => Ok((false, entry)),
            (Err(e), Err(legacy_err)) if self.is_entry_not_found(&e) => Err(legacy_err),
            (Err(e), _) => Err(e),
            (Ok(_), Err(e)) => Err(e),
        }
    }

    pub(crate) async fn entry(&self, name: &str, literal: bool) -> Result<RegistryEntry> {
        let value = if literal {
            self.inner.get_literal(name).await?
        } else {
            // Merge staged partial patches (such as settings-only updates) with history.
            self.inner
                .try_get(name)
                .await?
                .ok_or_else(|| StoreError::KeyNotFound {
                    store: self.inner.name().to_string(),
                    key: name.to_string(),
                })?
        };

        Self::decode_entry(self.inner.name(), name, &value)
    }

    /// Decode both transaction lookups and registrations from a folded index.
    pub(crate) fn decode_entry(
        store: &str,
        name: &str,
        value: &doc::Value,
    ) -> Result<RegistryEntry> {
        // The value should be a Doc (nested map) with "type" and "config" keys
        let doc = value
            .as_doc()
            .ok_or_else(|| StoreError::DeserializationFailed {
                store: store.to_string(),
                reason: format!("Entry '{name}' metadata is not a Doc"),
            })?;

        let type_id = doc
            .get("type")
            .and_then(|v: &doc::Value| v.as_text())
            .ok_or_else(|| StoreError::DeserializationFailed {
                store: store.to_string(),
                reason: format!("Entry '{name}' missing 'type' field"),
            })?
            .to_string();

        let config = match doc.get("config") {
            Some(doc::Value::Doc(d)) => d.clone(),
            Some(doc::Value::Text(s)) if s == "{}" => Doc::new(),
            Some(doc::Value::Text(_)) => {
                return Err(StoreError::DeserializationFailed {
                    store: store.to_string(),
                    reason: format!("Entry '{name}' config is a non-empty Text, expected Doc"),
                }
                .into());
            }
            _ => Doc::new(),
        };

        // Parse settings if present, default to empty settings
        let settings = match doc.get("settings") {
            Some(settings_value) => {
                let settings_doc =
                    settings_value
                        .as_doc()
                        .ok_or_else(|| StoreError::DeserializationFailed {
                            store: store.to_string(),
                            reason: format!("Entry '{name}' settings is not a Doc"),
                        })?;

                // Parse height_strategy if present
                let height_strategy = match settings_doc.get("height_strategy") {
                    Some(strategy_value) => {
                        let json = strategy_value.as_text().ok_or_else(|| {
                            StoreError::DeserializationFailed {
                                store: store.to_string(),
                                reason: format!(
                                    "Entry '{name}' height_strategy is not a text value"
                                ),
                            }
                        })?;
                        Some(serde_json::from_str(json).map_err(|e| {
                            StoreError::DeserializationFailed {
                                store: store.to_string(),
                                reason: format!(
                                    "Failed to parse height_strategy for '{name}': {e}"
                                ),
                            }
                        })?)
                    }
                    None => None,
                };

                SubtreeSettings { height_strategy }
            }
            None => SubtreeSettings::default(),
        };

        Ok(RegistryEntry {
            type_id,
            config,
            settings,
        })
    }

    /// Check if an entry is registered
    ///
    /// # Arguments
    /// * `name` - The name of the entry to check
    ///
    /// # Returns
    /// `true` if metadata could be read and decoded. Use [`Self::get_entry`]
    /// to distinguish absence from read or decode errors.
    pub async fn contains(&self, name: impl AsRef<str>) -> bool {
        self.get_entry(name).await.is_ok()
    }

    /// Stage a registration or metadata update in the current transaction.
    ///
    /// This does not convert existing data when changing the type ID. For
    /// `_index`, use a single-segment name; dots are interpreted as Doc paths.
    ///
    /// # Arguments
    /// * `name` - The name of the entry to register/update
    /// * `type_id` - The type identifier (e.g., "docstore:v0", "iroh:v0")
    /// * `config` - Type-specific configuration as a [`Doc`]
    ///
    /// # Returns
    /// Result indicating success or failure
    pub async fn set_entry(
        &self,
        name: impl AsRef<str>,
        type_id: impl Into<String>,
        config: Doc,
    ) -> Result<()> {
        let name = name.as_ref();
        let type_id = type_id.into();

        // Create the nested structure for this entry's metadata
        let mut metadata_doc = Doc::new();
        metadata_doc.set("type", doc::Value::Text(type_id));
        metadata_doc.set("config", doc::Value::Doc(config));

        // Set the metadata in the registry subtree
        self.inner.set(name, doc::Value::Doc(metadata_doc)).await?;

        Ok(())
    }

    /// Declare a Type for a literal row, together with its config.
    pub(crate) async fn set_literal_entry(
        &self,
        name: &str,
        type_id: &str,
        config: Doc,
    ) -> Result<()> {
        self.inner
            .transaction()
            .stage_registry_patch(
                self.inner.name(),
                Self::literal_declaration(name, type_id, config),
                None,
                Some(name),
            )
            .await
    }

    pub(crate) fn literal_declaration(name: &str, type_id: &str, config: Doc) -> Doc {
        let mut row = Doc::new();
        row.set("type", doc::Value::Text(type_id.to_string()));
        row.set("config", doc::Value::Doc(config));
        let mut patch = Doc::new();
        patch.set_literal(name, doc::Value::Doc(row));
        patch
    }

    async fn patch_literal(
        &self,
        name: &str,
        row: Doc,
        writer: Option<&'static str>,
    ) -> Result<()> {
        let mut patch = Doc::new();
        patch.set_literal(name, doc::Value::Doc(row));
        self.inner
            .transaction()
            .stage_registry_patch(
                self.inner.name(),
                patch,
                writer.map(|id| (name, id)),
                Some(name),
            )
            .await
    }

    pub(crate) async fn set_literal_config(
        &self,
        name: &str,
        config: Doc,
        writer: Option<&'static str>,
    ) -> Result<()> {
        self.entry(name, true).await?;
        let mut row = Doc::new();
        row.set("config", doc::Value::Doc(config));
        self.patch_literal(name, row, writer).await
    }

    fn settings_row(&self, settings: SubtreeSettings) -> Result<Doc> {
        let mut settings_doc = Doc::atomic();
        if let Some(strategy) = settings.height_strategy {
            // Serialize the strategy as a JSON string for storage
            let strategy_json =
                serde_json::to_string(&strategy).map_err(|e| StoreError::SerializationFailed {
                    store: self.inner.name().to_string(),
                    reason: format!("Failed to serialize height_strategy: {e}"),
                })?;
            settings_doc.set("height_strategy", doc::Value::Text(strategy_json));
        }
        let mut row = Doc::new();
        row.set("settings", doc::Value::Doc(settings_doc));
        Ok(row)
    }

    pub(crate) async fn set_literal_settings(
        &self,
        name: &str,
        settings: SubtreeSettings,
    ) -> Result<()> {
        if self.inner.name() == INDEX {
            Box::pin(self.inner.transaction().check_settings_type(name, true)).await?;
        }
        self.entry(name, true).await?;
        let row = self.settings_row(settings)?;
        self.patch_literal(name, row, None).await
    }

    /// List all registered entries
    ///
    /// # Returns
    /// A vector of entry names that are registered
    pub async fn list(&self) -> Result<Vec<String>> {
        let full_state: Doc = self
            .inner
            .transaction()
            .get_full_state(self.inner.name())
            .await?;

        // Get all top-level keys from the Doc and clone them to owned Strings
        let keys: Vec<String> = full_state.keys().cloned().collect();

        Ok(keys)
    }

    /// Get the settings for a subtree.
    ///
    /// Returns default settings if the subtree is not registered or has no settings.
    ///
    /// # Arguments
    /// * `name` - The name of the subtree
    ///
    /// # Returns
    /// The subtree settings (default if not found or not registered)
    pub async fn get_subtree_settings(&self, name: impl AsRef<str>) -> Result<SubtreeSettings> {
        match self.resolve_entry(name.as_ref()).await {
            Ok((_, entry)) => Ok(entry.settings),
            Err(e) if self.is_entry_not_found(&e) => Ok(SubtreeSettings::default()),
            Err(e) => Err(e),
        }
    }

    /// Update the settings for a registered subtree.
    ///
    /// The subtree must already be registered. This method stages only a
    /// `settings` Doc patch without copying `type` or `config`, supporting both
    /// literal and legacy path names.
    ///
    /// # Arguments
    /// * `name` - The name of the subtree
    /// * `settings` - The new settings to apply
    ///
    /// # Returns
    /// Result indicating success or failure. Returns an error if the subtree
    /// is not registered, if both literal and path registrations occupy a dotted
    /// name, or if concurrent registrations disagree.
    pub async fn set_subtree_settings(
        &self,
        name: impl AsRef<str>,
        settings: SubtreeSettings,
    ) -> Result<()> {
        let name = name.as_ref();

        let entry = self.resolve_entry(name).await;
        if self.inner.name() == INDEX {
            let tx = self.inner.transaction();
            match &entry {
                Ok((literal, _)) => Box::pin(tx.check_settings_type(name, *literal)).await?,
                Err(e) if self.is_entry_not_found(e) => {
                    // A tombstone can win the merged view while racing a declaration.
                    // With no visible row, check both possible forms of a dotted name.
                    Box::pin(tx.check_settings_type(name, true)).await?;
                    if name.contains('.') {
                        Box::pin(tx.check_settings_type(name, false)).await?;
                    }
                }
                Err(_) => {} // Preserve ambiguity and other registry errors.
            }
        }

        let (literal, _) = entry?;
        let row = self.settings_row(settings)?;
        let mut patch = Doc::new();
        if literal {
            patch.set_literal(name, doc::Value::Doc(row));
        } else {
            patch.set(name, doc::Value::Doc(row));
        }

        self.inner
            .transaction()
            .stage_registry_patch(self.inner.name(), patch, None, None)
            .await
    }
}
