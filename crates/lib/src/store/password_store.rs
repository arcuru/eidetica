//! Password-encrypted store wrapper for transparent encryption of any Store type.
//!
//! This module provides [`PasswordStore<S>`], a generic decorator that wraps any
//! [`Store`] type `S` with AES-256-GCM encryption using Argon2id-derived keys.
//! The wrapped store's type and configuration are stored encrypted in the `_index`
//! subtree.
//!
//! # Encryption Architecture
//!
//! Encryption is transparent to the wrapped store. Data flows as:
//!
//! ```text
//! Write: WrappedStore.put() → serialized bytes → encrypt() → ciphertext → stored in entry
//! Read:  entry data → decrypt() → serialized bytes → WrappedStore CRDT merge
//! ```
//!
//! Entry payloads are opaque bytes (`RawData = Vec<u8>`), so ciphertext is stored
//! verbatim without an additional text encoding (e.g. base64).
//!
//! The underlying CRDT (e.g., Doc) handles merging of decrypted data from multiple
//! entry tips. `PasswordStore<S>` delegates `Store::Data` to `S::Data` — encryption
//! is a transport-level concern, invisible at the type level.
//!
//! # Relay Node Support
//!
//! Relay nodes without the decryption key can store and forward encrypted entries.
//! It is unnecessary to decrypt the data before forwarding it to other nodes.

use std::marker::PhantomData;
use std::sync::{Arc, Mutex};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, AeadCore, OsRng, Payload},
};
use argon2::{Argon2, Params, password_hash::SaltString};
use async_trait::async_trait;
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use base64ct::{Base64, Encoding};

use crate::{
    Result, Transaction,
    crdt::{CRDTError, Doc, doc::Value},
    entry::ID,
    store::{
        ProjectionDescriptor, Registered, Store, StoreError, StoreStateModel,
        attribution::ConfigEvent, schema::ContributionType,
    },
    transaction::Encryptor,
};

pub(crate) const PASSWORD_TYPE: &str = "encrypted:password:v0";

/// Reserve a fixed budget for the JSON-escaped Type, independently of
/// config padding. Never spill a longer identifier into another block.
const WRAPPED_TYPE_BYTES: usize = 4096;
const WRAPPED_INFO_BLOCK: usize = 512;

/// Encrypted data fragment containing ciphertext and nonce.
///
/// Used for storing encrypted metadata (e.g., the wrapped store's configuration
/// in [`PasswordStoreConfig::wrapped_config`]). This is a storage container
/// with no CRDT semantics.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedFragment {
    /// AES-256-GCM encrypted ciphertext.
    pub ciphertext: Vec<u8>,
    /// 12-byte nonce for AES-GCM (must be unique per encryption).
    pub nonce: Vec<u8>,
}

/// AES-256-GCM nonce size (96 bits / 12 bytes).
const AES_GCM_NONCE_SIZE: usize = 12;

/// Default Argon2 memory cost in KiB (19 MiB)
pub const DEFAULT_ARGON2_M_COST: u32 = 19 * 1024;
/// Default Argon2 time cost (iterations)
pub const DEFAULT_ARGON2_T_COST: u32 = 2;
/// Default Argon2 parallelism
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Encryption metadata stored in _index config (plaintext)
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EncryptionInfo {
    /// Encryption algorithm (always "aes-256-gcm" for v1)
    pub algorithm: String,
    /// Key derivation function (always "argon2id" for v1)
    pub kdf: String,
    /// Base64-encoded salt for Argon2 (16 bytes)
    pub salt: String,
    /// Version for future compatibility
    pub version: String,
    /// Argon2 memory cost in KiB (defaults to 19 MiB if not specified)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_m_cost: Option<u32>,
    /// Argon2 time cost / iterations (defaults to 2 if not specified)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_t_cost: Option<u32>,
    /// Argon2 parallelism (defaults to 1 if not specified)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2_p_cost: Option<u32>,
}

/// Configuration stored in _index for PasswordStore.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PasswordStoreConfig {
    /// Encryption parameters (stored in plaintext in _index).
    pub encryption: EncryptionInfo,
    /// Encrypted wrapped store metadata.
    /// Contains the wrapped store's configuration, e.g: {"type": "docstore:v0", "config": "{}"}
    pub wrapped_config: EncryptedFragment,
}

impl From<EncryptedFragment> for Doc {
    fn from(frag: EncryptedFragment) -> Doc {
        let mut doc = Doc::new();
        doc.set("ciphertext", Base64::encode_string(&frag.ciphertext));
        doc.set("nonce", Base64::encode_string(&frag.nonce));
        doc
    }
}

impl TryFrom<&Doc> for EncryptedFragment {
    type Error = crate::Error;

    fn try_from(doc: &Doc) -> crate::Result<Self> {
        let bytes = |key: &str| -> crate::Result<Vec<u8>> {
            let b64 = doc
                .get_as::<&str>(key)
                .ok_or_else(|| CRDTError::ElementNotFound {
                    key: key.to_string(),
                })?;
            Base64::decode_vec(b64).map_err(|_| {
                CRDTError::DeserializationFailed {
                    reason: format!("{key}: invalid base64"),
                }
                .into()
            })
        };

        Ok(EncryptedFragment {
            ciphertext: bytes("ciphertext")?,
            nonce: bytes("nonce")?,
        })
    }
}

impl From<EncryptionInfo> for Doc {
    fn from(info: EncryptionInfo) -> Doc {
        // Functionally this is an atomic Doc, however we can save  small amount of space
        // by relying on this always being a sub-Doc of the PasswordStoreConfig type.
        let mut doc = Doc::new();
        doc.set("algorithm", info.algorithm);
        doc.set("kdf", info.kdf);
        doc.set("salt", info.salt);
        doc.set("version", info.version);
        if let Some(m) = info.argon2_m_cost {
            doc.set("argon2_m_cost", m);
        }
        if let Some(t) = info.argon2_t_cost {
            doc.set("argon2_t_cost", t);
        }
        if let Some(p) = info.argon2_p_cost {
            doc.set("argon2_p_cost", p);
        }
        doc
    }
}

impl TryFrom<&Doc> for EncryptionInfo {
    type Error = crate::Error;

    fn try_from(doc: &Doc) -> crate::Result<Self> {
        let text = |key: &str| -> crate::Result<String> {
            doc.get_as::<&str>(key).map(String::from).ok_or_else(|| {
                CRDTError::ElementNotFound {
                    key: key.to_string(),
                }
                .into()
            })
        };

        let cost = |key: &str| -> crate::Result<Option<u32>> {
            doc.get_as::<i64>(key)
                .map(|v| {
                    u32::try_from(v).map_err(|_| {
                        crate::Error::from(CRDTError::DeserializationFailed {
                            reason: format!("{key}: value {v} out of u32 range"),
                        })
                    })
                })
                .transpose()
        };

        Ok(EncryptionInfo {
            algorithm: text("algorithm")?,
            kdf: text("kdf")?,
            salt: text("salt")?,
            version: text("version")?,
            argon2_m_cost: cost("argon2_m_cost")?,
            argon2_t_cost: cost("argon2_t_cost")?,
            argon2_p_cost: cost("argon2_p_cost")?,
        })
    }
}

/// A declaration supplies both authenticated fragment fields. Outer-only
/// patches inherit the origin; a split fragment has no single provable origin.
fn declares_inner(event: &ConfigEvent) -> Option<bool> {
    let config = match event {
        ConfigEvent::Patch(Value::Doc(doc)) | ConfigEvent::Reset(Some(Value::Doc(doc))) => doc,
        _ => return None,
    };
    let Some(Value::Doc(fragment)) = config.get("wrapped_config") else {
        return Some(false);
    };
    match (fragment.get("ciphertext"), fragment.get("nonce")) {
        (Some(_), Some(_)) => Some(true),
        (None, None) => Some(false),
        _ => None,
    }
}

impl From<PasswordStoreConfig> for Doc {
    fn from(config: PasswordStoreConfig) -> Doc {
        // The config always needs to be written atomically to avoid problems with partial updates.
        let mut doc = Doc::atomic();
        doc.set("encryption", Value::Doc(config.encryption.into()));
        doc.set("wrapped_config", Value::Doc(config.wrapped_config.into()));
        doc
    }
}

impl TryFrom<&Doc> for PasswordStoreConfig {
    type Error = crate::Error;

    fn try_from(doc: &Doc) -> crate::Result<Self> {
        let sub = |key: &str| -> crate::Result<&Doc> {
            match doc.get(key) {
                Some(Value::Doc(d)) => Ok(d),
                _ => Err(CRDTError::ElementNotFound {
                    key: key.to_string(),
                }
                .into()),
            }
        };

        Ok(PasswordStoreConfig {
            encryption: sub("encryption")?.try_into()?,
            wrapped_config: sub("wrapped_config")?.try_into()?,
        })
    }
}

impl TryFrom<Doc> for PasswordStoreConfig {
    type Error = crate::Error;

    fn try_from(doc: Doc) -> crate::Result<Self> {
        Self::try_from(&doc)
    }
}

/// Wrapped store metadata serialized and encrypted during initialization.
#[derive(Serialize)]
struct WrappedStoreInfoRef<'a> {
    #[serde(rename = "type")]
    type_id: &'a str,
    config: &'a Doc,
}

/// Decrypted wrapped store metadata.
///
/// `open` parses it only to validate the type and drops it immediately. A structured
/// Store's historical reads also use its config. Its `String` and `Doc` allocations are
/// ordinary owners: dropping them does not wipe their contents.
#[derive(Deserialize)]
struct WrappedStoreInfo {
    #[serde(rename = "type")]
    type_id: String,
    config: Doc,
}

fn wrapped_type_spare<S: Store>() -> serde_json::Result<usize> {
    let mut encoded = ByteCounter(0);
    serde_json::to_writer(&mut encoded, S::type_id())?;
    WRAPPED_TYPE_BYTES
        .checked_sub(encoded.0)
        .ok_or_else(|| <serde_json::Error as serde::ser::Error>::custom("invalid protected Type"))
}

fn wrapped_info<S: Store>(config: &Doc) -> serde_json::Result<SecretBytes> {
    let info = WrappedStoreInfoRef {
        type_id: S::type_id(),
        config,
    };
    if S::uses_structured_history() {
        let spare = wrapped_type_spare::<S>()?;
        SecretBytes::json_padded(&info, spare, WRAPPED_INFO_BLOCK)
    } else {
        SecretBytes::json(&info)
    }
}

/// Fixed `TypeMismatch::actual` text: the decrypted wrapped type is not echoed.
const REDACTED_WRAPPED_TYPE: &str = "a different encrypted wrapped Store type";

/// Private owner for PasswordStore plaintext bytes and temporary keys.
///
/// The current allocation is zeroized when the owner drops, including on early return and
/// panic unwinding. Zeroization covers only this allocation's current capacity: copies made by
/// callers, earlier reallocations, parsers, crypto libraries, or the allocator are outside it.
///
/// This type intentionally implements no `Debug`, `Display`, `Clone`, `Serialize` or
/// `Deserialize`. Ownership leaves only through [`SecretBytes::into_vec`], which explicitly
/// transfers the allocation to an ordinary caller-owned `Vec` without wiping or copying it.
struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Guard an existing allocation, such as AES-GCM output or a parsed field.
    fn from_vec(bytes: Vec<u8>) -> Self {
        #[cfg(test)]
        let bytes = {
            let mut bytes = bytes;
            hardening_tests::observer::register_owned(&mut bytes);
            bytes
        };
        Self(Zeroizing::new(bytes))
    }

    /// A zero-filled buffer of `len` bytes, such as a derived-key output.
    fn zeroed(len: usize) -> Self {
        Self::from_vec(vec![0; len])
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Transfer the allocation to an ordinary caller-owned `Vec` without copying it.
    ///
    /// The returned bytes are no longer cleaned up by this owner.
    fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.0)
    }

    /// Serialize `value` as JSON directly into a guarded buffer.
    ///
    /// A first pass only measures the output, so the guarded buffer is allocated once at its
    /// final size and serialization never reallocates (and abandons) partial plaintext.
    /// The guard exists before any plaintext is written, so a failed serialization wipes
    /// whatever partial output it produced.
    fn json<T: Serialize>(value: &T) -> serde_json::Result<Self> {
        Self::json_padded(value, 0, 1)
    }

    /// Like [`Self::json`], with trailing whitespace up to a multiple of `block`.
    fn json_padded<T: Serialize>(
        value: &T,
        extra: usize,
        block: usize,
    ) -> serde_json::Result<Self> {
        let mut counter = ByteCounter(0);
        serde_json::to_writer(&mut counter, value)?;
        let len = (counter.0 + extra).next_multiple_of(block);
        let mut output = Self::from_vec(Vec::with_capacity(len));
        serde_json::to_writer(&mut *output.0, value)?;
        output.0.resize(len, b' ');
        Ok(output)
    }
}

/// `io::Write` sink that only counts bytes.
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Deserialize a completed byte array into a [`SecretBytes`] owner.
///
/// Only the completed field is guarded. If deserialization fails part-way through, serde's
/// partially built vector and its growth copies are ordinary allocations and are not wiped.
fn deserialize_secret_bytes<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<SecretBytes, D::Error> {
    Vec::<u8>::deserialize(deserializer).map(SecretBytes::from_vec)
}

/// Internal state of a PasswordStore
#[derive(Debug, Clone, PartialEq, Eq)]
enum PasswordStoreState {
    /// Just created via get_store(), no encryption configured yet
    Uninitialized,
    /// Has encryption config, but not yet decrypted for this session
    Locked,
    /// Decrypted, ready to use the wrapped store
    Unlocked,
}

/// Securely stored password with automatic zeroization
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Password {
    salt: String,
    password: String,
    /// Argon2 memory cost in KiB
    argon2_m_cost: u32,
    /// Argon2 time cost
    argon2_t_cost: u32,
    /// Argon2 parallelism
    argon2_p_cost: u32,
}

/// Cached derived master key, zeroized when its last owner drops.
struct DerivedKey {
    key: Option<SecretBytes>,
}

impl DerivedKey {
    fn new() -> Self {
        Self { key: None }
    }

    /// Take ownership of a guarded key buffer without copying it.
    fn set(&mut self, key: SecretBytes) {
        self.key = Some(key);
    }

    fn get(&self) -> Option<&[u8]> {
        self.key.as_ref().map(SecretBytes::as_bytes)
    }
}

/// Password-based encryptor implementing the Encryptor trait
///
/// Provides AES-256-GCM encryption with Argon2id key derivation.
/// Caches the derived key to avoid expensive re-derivation on every operation.
struct PasswordEncryptor {
    password: Password,
    subtree_name: String,
    store_identity: Vec<u8>,
    /// Cached derived key (zeroized on drop, thread-safe)
    derived_key: Arc<Mutex<DerivedKey>>,
}

#[derive(Serialize)]
struct EncryptedRecordEnvelope<'a> {
    key: &'a [u8],
    value: &'a [u8],
}

/// Decrypted row envelope whose completed fields are guarded until transferred.
#[derive(Deserialize)]
struct DecryptedRecordEnvelope {
    #[serde(deserialize_with = "deserialize_secret_bytes")]
    key: SecretBytes,
    #[serde(deserialize_with = "deserialize_secret_bytes")]
    value: SecretBytes,
}

impl PasswordEncryptor {
    /// Create a new PasswordEncryptor
    fn new(password: Password, subtree_name: String, database_id: &[u8]) -> Self {
        let mut store_identity = database_id.to_vec();
        store_identity.push(0);
        store_identity.extend_from_slice(subtree_name.as_bytes());
        Self {
            password,
            subtree_name,
            store_identity,
            derived_key: Arc::new(Mutex::new(DerivedKey::new())),
        }
    }

    /// Execute a function with access to the encryption key (with caching)
    ///
    /// Provides a reference to the key without cloning it. This avoids
    /// leaving unzeroized copies of the key in memory. The lock is held
    /// during key derivation to prevent concurrent derivation races.
    fn with_key<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&[u8]) -> Result<R>,
    {
        let mut guard = self.derived_key.lock().unwrap();

        // Check if key is already cached
        if let Some(key) = guard.get() {
            return f(key);
        }

        // Derive the key (expensive Argon2 operation, but only done once). The output buffer is
        // guarded before any fallible step and then moved into the cache without copying.
        let mut key = SecretBytes::zeroed(32);
        let salt = SaltString::from_b64(&self.password.salt).map_err(|e| {
            StoreError::ImplementationError {
                store: self.subtree_name.clone(),
                reason: format!("Invalid salt: {e}"),
            }
        })?;

        // Build Argon2 with configured parameters
        let params = Params::new(
            self.password.argon2_m_cost,
            self.password.argon2_t_cost,
            self.password.argon2_p_cost,
            Some(32), // output length
        )
        .map_err(|e| StoreError::ImplementationError {
            store: self.subtree_name.clone(),
            reason: format!("Invalid Argon2 parameters: {e}"),
        })?;

        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

        argon2
            .hash_password_into(
                self.password.password.as_bytes(),
                salt.as_str().as_bytes(),
                key.as_mut_bytes(),
            )
            .map_err(|e| StoreError::ImplementationError {
                store: self.subtree_name.clone(),
                reason: format!("Key derivation failed: {e}"),
            })?;

        // Cache the key for future use
        guard.set(key);

        // Execute function with the derived key (guard still held)
        f(guard.get().unwrap())
    }

    fn record_key_material(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.with_key(|master| {
            Ok(Zeroizing::new(blake3::derive_key(
                "eidetica/password-store/record-key/v1",
                master,
            )))
        })
    }

    fn record_value_material(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.with_key(|master| {
            Ok(Zeroizing::new(blake3::derive_key(
                "eidetica/password-store/record-value/v1",
                master,
            )))
        })
    }

    /// Encrypt one row envelope with a caller-supplied 12-byte nonce.
    fn encrypt_record_with_nonce(
        &self,
        logical_key: &[u8],
        plaintext: &[u8],
        nonce: &[u8],
    ) -> Result<Vec<u8>> {
        let key = self.record_value_material()?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|error| {
            StoreError::ImplementationError {
                store: self.subtree_name.clone(),
                reason: format!("Failed to create record cipher: {error}"),
            }
        })?;
        let physical_key = self.physical_record_key(logical_key)?;
        let aad = physical_record_aad(&self.store_identity, &physical_key);
        let envelope = SecretBytes::json(&EncryptedRecordEnvelope {
            key: logical_key,
            value: plaintext,
        })?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: envelope.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|error| StoreError::ImplementationError {
                store: self.subtree_name.clone(),
                reason: format!("Record encryption failed: {error}"),
            })?;
        drop(envelope);
        let mut result = nonce.to_vec();
        result.extend(ciphertext);
        Ok(result)
    }
}

impl Encryptor for PasswordEncryptor {
    fn inner_registration(&self, outer_type: &str, outer_config: &Doc) -> Result<(String, Doc)> {
        let unavailable = || StoreError::HistoryUnavailable {
            store: self.subtree_name.clone(),
            reason: "historical wrapped registration is locked or unavailable".to_string(),
        };
        if outer_type != PASSWORD_TYPE {
            return Err(unavailable().into());
        }
        let config = PasswordStoreConfig::try_from(outer_config).map_err(|_| unavailable())?;
        let params = &config.encryption;
        // Reuse the unlocked key only for identical effective parameters. Old Entries
        // cannot choose a derivation to run.
        if params.version != "v0"
            || params.algorithm != "aes-256-gcm"
            || params.kdf != "argon2id"
            || params.salt != self.password.salt
            || params.argon2_m_cost.unwrap_or(DEFAULT_ARGON2_M_COST) != self.password.argon2_m_cost
            || params.argon2_t_cost.unwrap_or(DEFAULT_ARGON2_T_COST) != self.password.argon2_t_cost
            || params.argon2_p_cost.unwrap_or(DEFAULT_ARGON2_P_COST) != self.password.argon2_p_cost
            || config.wrapped_config.nonce.len() != AES_GCM_NONCE_SIZE
        {
            return Err(unavailable().into());
        }
        self.with_key(|key| {
            let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| unavailable())?;
            let plaintext = cipher
                .decrypt(
                    Nonce::from_slice(&config.wrapped_config.nonce),
                    config.wrapped_config.ciphertext.as_slice(),
                )
                .map(SecretBytes::from_vec)
                .map_err(|_| unavailable())?;
            let info: WrappedStoreInfo =
                serde_json::from_slice(plaintext.as_bytes()).map_err(|_| unavailable())?;
            Ok((info.type_id, info.config))
        })
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        // Wire format: nonce (12 bytes) || ciphertext
        if ciphertext.len() < AES_GCM_NONCE_SIZE {
            return Err(StoreError::DeserializationFailed {
                store: self.subtree_name.clone(),
                reason: format!(
                    "Ciphertext too short: expected at least {} bytes, got {}",
                    AES_GCM_NONCE_SIZE,
                    ciphertext.len()
                ),
            }
            .into());
        }

        let (nonce_bytes, encrypted_data) = ciphertext.split_at(AES_GCM_NONCE_SIZE);

        // Use the encryption key without cloning
        self.with_key(|encryption_key| {
            // Create cipher
            let cipher = Aes256Gcm::new_from_slice(encryption_key).map_err(|e| {
                StoreError::ImplementationError {
                    store: self.subtree_name.clone(),
                    reason: format!("Failed to create cipher: {e}"),
                }
            })?;

            // Decrypt
            let nonce = Nonce::from_slice(nonce_bytes);
            cipher.decrypt(nonce, encrypted_data).map_err(|_| {
                StoreError::ImplementationError {
                    store: self.subtree_name.clone(),
                    reason: "Decryption failed".to_string(),
                }
                .into()
            })
        })
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        // Use the encryption key without cloning
        self.with_key(|encryption_key| {
            // Create cipher
            let cipher = Aes256Gcm::new_from_slice(encryption_key).map_err(|e| {
                StoreError::ImplementationError {
                    store: self.subtree_name.clone(),
                    reason: format!("Failed to create cipher: {e}"),
                }
            })?;

            // Generate random nonce
            let nonce = Aes256Gcm::generate_nonce(&mut OsRng);

            // Encrypt
            let ciphertext =
                cipher
                    .encrypt(&nonce, plaintext)
                    .map_err(|e| StoreError::ImplementationError {
                        store: self.subtree_name.clone(),
                        reason: format!("Encryption failed: {e}"),
                    })?;

            // Wire format: nonce (12 bytes) || ciphertext
            let mut result = nonce.to_vec();
            result.extend(ciphertext);
            Ok(result)
        })
    }

    fn physical_record_key(&self, logical_key: &[u8]) -> Result<Vec<u8>> {
        let key = self.record_key_material()?;
        Ok(blake3::keyed_hash(&key, logical_key).as_bytes().to_vec())
    }

    fn encrypt_record(&self, logical_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        self.encrypt_record_with_nonce(logical_key, plaintext, nonce.as_slice())
    }

    fn decrypt_record(&self, physical_key: &[u8], ciphertext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        if ciphertext.len() < AES_GCM_NONCE_SIZE {
            return Err(StoreError::DeserializationFailed {
                store: self.subtree_name.clone(),
                reason: "Encrypted record is shorter than its nonce".to_string(),
            }
            .into());
        }
        let (nonce, ciphertext) = ciphertext.split_at(AES_GCM_NONCE_SIZE);
        let key = self.record_value_material()?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|error| {
            StoreError::ImplementationError {
                store: self.subtree_name.clone(),
                reason: format!("Failed to create record cipher: {error}"),
            }
        })?;
        let aad = physical_record_aad(&self.store_identity, physical_key);
        let envelope_json = SecretBytes::from_vec(
            cipher
                .decrypt(
                    Nonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| StoreError::DataCorruption {
                    store: self.subtree_name.clone(),
                    reason: "record authentication failed".to_string(),
                })?,
        );
        // The parser error is not carried: its message can quote decrypted content.
        let envelope: DecryptedRecordEnvelope = serde_json::from_slice(envelope_json.as_bytes())
            .map_err(|_| StoreError::DeserializationFailed {
                store: self.subtree_name.clone(),
                reason: "malformed record envelope".to_string(),
            })?;
        drop(envelope_json);
        if self.physical_record_key(envelope.key.as_bytes())? != physical_key {
            return Err(StoreError::DataCorruption {
                store: self.subtree_name.clone(),
                reason: "record envelope key does not match its physical key".to_string(),
            }
            .into());
        }
        // Accepted fields move into the existing output API without copying.
        Ok((envelope.key.into_vec(), envelope.value.into_vec()))
    }

    fn projection_descriptor(&self, descriptor: ProjectionDescriptor) -> ProjectionDescriptor {
        ProjectionDescriptor {
            name: format!("eidetica/password/{}", descriptor.name),
            version: descriptor.version,
        }
    }
}

fn physical_record_aad(store_identity: &[u8], physical_key: &[u8]) -> Vec<u8> {
    let mut aad = b"eidetica/password-store/record-envelope/v1\0".to_vec();
    aad.extend_from_slice(store_identity);
    aad.push(0);
    aad.extend_from_slice(physical_key);
    aad
}

/// Password-encrypted store wrapper.
///
/// Wraps any [`Store`] type with transparent AES-256-GCM encryption using
/// password-derived keys (Argon2id). The type parameter `S` specifies the
/// wrapped store type, and `PasswordStore<S>` delegates `Store::Data` to
/// `S::Data` — encryption is a transport-level concern invisible at the type level.
///
/// # Type Parameter
///
/// * `S` - The wrapped store type (e.g., `DocStore`, `Table<T>`)
///
/// # State Machine
///
/// PasswordStore has three states (derived from internal fields):
///
/// 1. **Uninitialized** - Created via `get_store()`, no encryption configured
/// 2. **Locked** - Has encryption config, not yet decrypted
/// 3. **Unlocked** - Decrypted and ready to use
///
/// State transitions:
/// - `get_store()` → Uninitialized (new) or Locked (existing)
/// - `initialize()` → Unlocked (from Uninitialized only)
/// - `open()` → Unlocked (from Locked only)
///
/// # Security
///
/// - **Encryption**: AES-256-GCM authenticated encryption
/// - **Key Derivation**: Argon2id memory-hard password hashing
/// - **Nonces**: Unique random nonce per encryption operation
/// - **Zeroization**: The converted password, temporary and cached keys, and local
///   plaintext JSON buffers live in zeroizing owners that clear their current allocation
///   on drop, including on errors, cancellation and unwinding
/// - **Diagnostics**: Errors about malformed decrypted metadata or rows do not include
///   decrypted content
///
/// # Limitations
///
/// - **Password Loss**: Losing the password means permanent data loss
/// - **Performance**: Encryption/decryption overhead on every operation
/// - **Metadata**: Backends can observe record counts, ciphertext sizes, and access patterns
/// - **Memory**: Cleanup is best-effort for the owners above. Caller copies, plaintext
///   returned to the application, parsed `Doc`/CRDT values, parser, KDF, cipher and
///   allocator copies are not erased, and the registered encryptor (with its password and
///   key) lives until the last clone of the transaction drops
///
/// # Examples
///
/// Creating a new encrypted store:
///
/// ```rust,no_run
/// # use eidetica::{Instance, backend::database::InMemory, crdt::Doc, Database};
/// # use eidetica::store::{PasswordStore, DocStore};
/// # use eidetica::auth::generate_keypair;
/// # async fn example() -> eidetica::Result<()> {
/// # let backend = InMemory::new();
/// # let instance = Instance::open_backend(Box::new(backend)).await?;
/// # let (private_key, _) = generate_keypair();
/// # let db = Database::create(&instance, private_key, Doc::new()).await?;
/// let tx = db.new_transaction().await?;
/// let mut encrypted = tx.get_store::<PasswordStore<DocStore>>("secrets").await?;
/// encrypted.initialize("my_password", Doc::new()).await?;
///
/// let docstore = encrypted.inner().await?;
/// docstore.set("key", "secret value").await?;
/// tx.commit().await?;
/// # Ok(())
/// # }
/// ```
///
/// Opening an existing encrypted store:
///
/// ```rust,no_run
/// # use eidetica::{Instance, backend::database::InMemory, crdt::Doc, Database};
/// # use eidetica::store::{PasswordStore, DocStore};
/// # use eidetica::auth::generate_keypair;
/// # async fn example() -> eidetica::Result<()> {
/// # let backend = InMemory::new();
/// # let instance = Instance::open_backend(Box::new(backend)).await?;
/// # let (private_key, _) = generate_keypair();
/// # let db = Database::create(&instance, private_key, Doc::new()).await?;
/// let tx = db.new_transaction().await?;
/// let mut store = tx.get_store::<PasswordStore<DocStore>>("secrets").await?;
/// store.open("my_password")?;
///
/// let docstore = store.inner().await?;
/// let value = docstore.get("key").await?;
/// # Ok(())
/// # }
/// ```
pub struct PasswordStore<S: Store> {
    /// Subtree name
    name: String,
    /// Transaction reference
    transaction: Transaction,
    /// Encryption configuration (None if uninitialized)
    config: Option<PasswordStoreConfig>,
    /// Cached password (zeroized on drop)
    cached_password: Option<Password>,
    /// Phantom type for the wrapped store
    _phantom: PhantomData<S>,
}

impl<S: Store> PasswordStore<S> {
    /// Derive the current state from internal fields
    fn state(&self) -> PasswordStoreState {
        match (&self.config, &self.cached_password) {
            (None, _) => PasswordStoreState::Uninitialized,
            (Some(_), None) => PasswordStoreState::Locked,
            (Some(_), Some(_)) => PasswordStoreState::Unlocked,
        }
    }
}

impl<S: Store> Registered for PasswordStore<S> {
    fn type_id() -> &'static str {
        // Explicitly use v0 to indicate instability
        PASSWORD_TYPE
    }
}

#[async_trait]
impl<S: Store> Store for PasswordStore<S> {
    type Data = S::Data;

    fn uses_structured_history() -> bool {
        S::uses_structured_history()
    }

    fn state_model() -> StoreStateModel<Self::Data> {
        let inner = S::state_model();
        let descriptor = inner.descriptor();
        inner.with_descriptor(ProjectionDescriptor {
            name: format!("eidetica/password/{}", descriptor.name),
            version: descriptor.version,
        })
    }

    async fn load(txn: &Transaction, subtree_name: String) -> Result<Self> {
        // Try to load config from _index to determine state
        let index_store = txn.get_index().await?;
        let info = index_store
            .entry(&subtree_name, Self::uses_literal_registration())
            .await?;

        // Type validation
        if !Self::supports_type_id(&info.type_id) {
            return Err(StoreError::TypeMismatch {
                store: subtree_name,
                expected: Self::type_id().to_string(),
                actual: info.type_id,
            }
            .into());
        }

        // Determine state based on config content
        // Empty Doc means uninitialized, non-empty means locked
        let config = if info.config.is_empty() {
            None
        } else {
            // Parse the config from the Doc
            let config: PasswordStoreConfig =
                info.config.try_into().map_err(|e: crate::Error| {
                    StoreError::DeserializationFailed {
                        store: subtree_name.clone(),
                        reason: format!("Failed to parse PasswordStoreConfig: {e}"),
                    }
                })?;

            // Validate encryption parameters
            if config.encryption.algorithm != "aes-256-gcm" {
                return Err(StoreError::InvalidConfiguration {
                    store: subtree_name,
                    reason: format!(
                        "Unsupported encryption algorithm: {}",
                        config.encryption.algorithm
                    ),
                }
                .into());
            }

            if config.encryption.kdf != "argon2id" {
                return Err(StoreError::InvalidConfiguration {
                    store: subtree_name,
                    reason: format!("Unsupported KDF: {}", config.encryption.kdf),
                }
                .into());
            }

            Some(config)
        };

        Ok(Self {
            name: subtree_name,
            transaction: txn.clone(),
            config,
            cached_password: None,
            _phantom: PhantomData,
        })
    }

    async fn register(txn: &Transaction, subtree_name: String) -> Result<Self> {
        // Register in _index with empty config (marks as uninitialized)
        let index_store = txn.get_index().await?;
        if Self::uses_structured_history() {
            wrapped_type_spare::<S>().map_err(|_| StoreError::InvalidOperation {
                store: subtree_name.clone(),
                operation: "register".to_string(),
                reason: "invalid protected Type".to_string(),
            })?;
        }
        if Self::uses_literal_registration() {
            index_store
                .set_literal_entry(&subtree_name, Self::type_id(), Self::default_config())
                .await?;
        } else {
            index_store
                .set_entry(&subtree_name, Self::type_id(), Self::default_config())
                .await?;
        }

        Ok(Self {
            name: subtree_name,
            transaction: txn.clone(),
            config: None,
            cached_password: None,
            _phantom: PhantomData,
        })
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn transaction(&self) -> &Transaction {
        &self.transaction
    }
}

impl<S: Store> PasswordStore<S> {
    /// Initialize encryption on an uninitialized store
    ///
    /// This configures encryption for a PasswordStore that was obtained via
    /// `get_store()`. The wrapped store's type (derived from `S`) and config
    /// are encrypted and stored in the PasswordStore's configuration in `_index`.
    ///
    /// After calling this method, the store transitions to the Unlocked state
    /// and is ready to use.
    ///
    /// # Arguments
    /// * `password` - Password for encryption. After the state check, it is converted and moved
    ///   into a zeroizing owner before any fallible work. An argument rejected by the state
    ///   check, and copies the caller retains, are not zeroized by this method.
    /// * `wrapped_config` - Configuration for wrapped store
    ///
    /// # Returns
    /// Ok(()) on success, the store is now unlocked
    ///
    /// # Errors
    /// - Returns error if store is not in Uninitialized state
    /// - Returns error if encryption fails
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use eidetica::{Instance, backend::database::InMemory, crdt::Doc, Database};
    /// # use eidetica::store::{PasswordStore, DocStore};
    /// # use eidetica::auth::generate_keypair;
    /// # async fn example() -> eidetica::Result<()> {
    /// # let backend = InMemory::new();
    /// # let instance = Instance::open_backend(Box::new(backend)).await?;
    /// # let (private_key, _) = generate_keypair();
    /// # let db = Database::create(&instance, private_key, Doc::new()).await?;
    /// let tx = db.new_transaction().await?;
    /// let mut encrypted = tx.get_store::<PasswordStore<DocStore>>("secrets").await?;
    /// encrypted.initialize("my_password", Doc::new()).await?;
    ///
    /// let docstore = encrypted.inner().await?;
    /// docstore.set("key", "secret value").await?;
    /// tx.commit().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn initialize(
        &mut self,
        password: impl Into<String>,
        wrapped_config: Doc,
    ) -> Result<()> {
        // Check state is Uninitialized
        if self.state() != PasswordStoreState::Uninitialized {
            return Err(StoreError::InvalidOperation {
                store: self.name.clone(),
                operation: "initialize".to_string(),
                reason: "Store is already initialized - use open() instead".to_string(),
            }
            .into());
        }

        // Generate encryption parameters
        let salt = SaltString::generate(&mut OsRng);

        // Move the converted password into its zeroizing owner before any fallible work or
        // await, using default Argon2 parameters.
        let password = Password {
            salt: salt.as_str().to_string(),
            password: password.into(),
            argon2_m_cost: DEFAULT_ARGON2_M_COST,
            argon2_t_cost: DEFAULT_ARGON2_T_COST,
            argon2_p_cost: DEFAULT_ARGON2_P_COST,
        };

        // Build Argon2 with configured parameters
        let params = Params::new(
            password.argon2_m_cost,
            password.argon2_t_cost,
            password.argon2_p_cost,
            Some(32),
        )
        .map_err(|e| StoreError::ImplementationError {
            store: self.name.clone(),
            reason: format!("Invalid Argon2 parameters: {e}"),
        })?;
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

        // Derive encryption key from password
        let mut encryption_key = SecretBytes::zeroed(32);
        argon2
            .hash_password_into(
                password.password.as_bytes(),
                salt.as_str().as_bytes(),
                encryption_key.as_mut_bytes(),
            )
            .map_err(|e| StoreError::ImplementationError {
                store: self.name.clone(),
                reason: format!("Failed to derive encryption key: {e}"),
            })?;

        // Create cipher
        let cipher = Aes256Gcm::new_from_slice(encryption_key.as_bytes()).map_err(|e| {
            StoreError::ImplementationError {
                store: self.name.clone(),
                reason: format!("Failed to create cipher: {e}"),
            }
        })?;

        // Encrypt wrapped store metadata. The JSON plaintext is guarded and dropped before
        // the persistence await below.
        let config_nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let wrapped_config_ciphertext = {
            let wrapped_json = wrapped_info::<S>(&wrapped_config)?;
            cipher
                .encrypt(&config_nonce, wrapped_json.as_bytes())
                .map_err(|e| StoreError::ImplementationError {
                    store: self.name.clone(),
                    reason: format!("Failed to encrypt wrapped config: {e}"),
                })?
        };
        drop(wrapped_config);

        // Wipe the temporary encryption key as soon as it is no longer needed
        drop(cipher);
        drop(encryption_key);

        // Create configuration
        let config = PasswordStoreConfig {
            encryption: EncryptionInfo {
                algorithm: "aes-256-gcm".to_string(),
                kdf: "argon2id".to_string(),
                salt: password.salt.clone(),
                version: "v0".to_string(),
                argon2_m_cost: Some(password.argon2_m_cost),
                argon2_t_cost: Some(password.argon2_t_cost),
                argon2_p_cost: Some(password.argon2_p_cost),
            },
            wrapped_config: EncryptedFragment {
                ciphertext: wrapped_config_ciphertext,
                nonce: config_nonce.to_vec(),
            },
        };

        let index = self.transaction.get_index().await?;
        let literal = Self::uses_literal_registration();
        if literal {
            index.entry(&self.name, true).await?;
        }
        let encryptor = Box::new(PasswordEncryptor::new(
            password.clone(),
            self.name.clone(),
            self.transaction.database_id().to_string().as_bytes(),
        ));
        self.transaction.initialize_encrypted_store(
            &self.name,
            literal,
            config.clone().into(),
            encryptor,
        )?;

        // Update internal state
        self.config = Some(config);
        self.cached_password = Some(password);

        Ok(())
    }

    /// Open (unlock) the encrypted store with a password
    ///
    /// This decrypts the wrapped store configuration and caches the password
    /// for subsequent encrypt/decrypt operations.
    ///
    /// # Arguments
    /// * `password` - Password to decrypt the store
    ///
    /// # Returns
    /// Ok(()) if password is correct, Err otherwise
    ///
    /// # Errors
    /// - Returns error if store is Uninitialized (use `initialize()` first)
    /// - Returns error if store is already Unlocked
    /// - Returns error if password is incorrect
    ///
    /// # Security
    /// The password is cached in memory (with zeroization on drop) for
    /// convenience. After the state check, it is converted and moved into a zeroizing
    /// owner before any fallible work; an argument rejected by the state check, and copies
    /// the caller retains, are not zeroized by this method. Errors about malformed
    /// decrypted metadata or a mismatched wrapped type do not include decrypted content.
    pub fn open(&mut self, password: impl Into<String>) -> Result<()> {
        // Check state
        match self.state() {
            PasswordStoreState::Uninitialized => {
                return Err(StoreError::InvalidOperation {
                    store: self.name.clone(),
                    operation: "open".to_string(),
                    reason: "Store is not initialized - call initialize() first".to_string(),
                }
                .into());
            }
            PasswordStoreState::Unlocked => {
                return Err(StoreError::InvalidOperation {
                    store: self.name.clone(),
                    operation: "open".to_string(),
                    reason: "Store is already open".to_string(),
                }
                .into());
            }
            PasswordStoreState::Locked => {}
        }

        let config = self.config.as_ref().expect("Locked state requires config");

        // Move the converted password into its zeroizing owner before any fallible work,
        // with Argon2 parameters from config (with defaults).
        let password = Password {
            salt: config.encryption.salt.clone(),
            password: password.into(),
            argon2_m_cost: config
                .encryption
                .argon2_m_cost
                .unwrap_or(DEFAULT_ARGON2_M_COST),
            argon2_t_cost: config
                .encryption
                .argon2_t_cost
                .unwrap_or(DEFAULT_ARGON2_T_COST),
            argon2_p_cost: config
                .encryption
                .argon2_p_cost
                .unwrap_or(DEFAULT_ARGON2_P_COST),
        };

        // Derive encryption key
        let mut encryption_key = SecretBytes::zeroed(32);
        let salt = SaltString::from_b64(&config.encryption.salt).map_err(|e| {
            StoreError::ImplementationError {
                store: self.name.clone(),
                reason: format!("Invalid salt in config: {e}"),
            }
        })?;

        // Build Argon2 with configured parameters
        let params = Params::new(
            password.argon2_m_cost,
            password.argon2_t_cost,
            password.argon2_p_cost,
            Some(32),
        )
        .map_err(|e| StoreError::ImplementationError {
            store: self.name.clone(),
            reason: format!("Invalid Argon2 parameters: {e}"),
        })?;
        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

        argon2
            .hash_password_into(
                password.password.as_bytes(),
                salt.as_str().as_bytes(),
                encryption_key.as_mut_bytes(),
            )
            .map_err(|e| StoreError::ImplementationError {
                store: self.name.clone(),
                reason: format!("Failed to derive encryption key: {e}"),
            })?;

        // Decrypt wrapped config
        let cipher = Aes256Gcm::new_from_slice(encryption_key.as_bytes()).map_err(|e| {
            StoreError::ImplementationError {
                store: self.name.clone(),
                reason: format!("Failed to create cipher: {e}"),
            }
        })?;

        // Validate nonce length (must be 12 bytes for AES-GCM)
        if config.wrapped_config.nonce.len() != 12 {
            return Err(StoreError::InvalidConfiguration {
                store: self.name.clone(),
                reason: format!(
                    "Invalid nonce length: expected 12 bytes, got {}",
                    config.wrapped_config.nonce.len()
                ),
            }
            .into());
        }
        let config_nonce = Nonce::from_slice(&config.wrapped_config.nonce);

        let decrypted_config = SecretBytes::from_vec(
            cipher
                .decrypt(config_nonce, config.wrapped_config.ciphertext.as_slice())
                .map_err(|_| StoreError::ImplementationError {
                    store: self.name.clone(),
                    reason: "Failed to decrypt wrapped config - incorrect password?".to_string(),
                })?,
        );

        // Wipe the temporary encryption key as soon as it is no longer needed
        drop(cipher);
        drop(encryption_key);

        // Parse wrapped store info, then wipe the decrypted JSON. The parser error is not
        // carried: its message can quote decrypted content.
        let wrapped_info: WrappedStoreInfo = serde_json::from_slice(decrypted_config.as_bytes())
            .map_err(|_| StoreError::DeserializationFailed {
                store: self.name.clone(),
                reason: "Failed to parse wrapped store info".to_string(),
            })?;
        drop(decrypted_config);

        // Verify the stored wrapped type matches the static type parameter S. The parsed
        // metadata is not retained, and the decrypted type is not echoed in the error.
        let supported = S::supports_type_id(&wrapped_info.type_id);
        drop(wrapped_info);
        if !supported {
            return Err(StoreError::TypeMismatch {
                store: self.name.clone(),
                expected: S::type_id().to_string(),
                actual: REDACTED_WRAPPED_TYPE.to_string(),
            }
            .into());
        }

        // Registration can fail after commit freezes a transaction clone.
        let encryptor = Box::new(PasswordEncryptor::new(
            password.clone(),
            self.name.clone(),
            self.transaction.database_id().to_string().as_bytes(),
        ));
        self.transaction.register_encryptor(&self.name, encryptor)?;
        self.cached_password = Some(password);

        Ok(())
    }

    /// Change the Type and complete config of an unlocked structured Store from the
    /// current Entry on, keeping its password and key parameters.
    ///
    /// Only freshly encrypted metadata is staged. It adds no value and does not
    /// rewrite or reinterpret earlier ones.
    ///
    /// # Errors
    /// Returns an error if the Store is locked, or if either Type is not structured.
    pub async fn declare_inner<T: Store>(self, wrapped_config: Doc) -> Result<PasswordStore<T>> {
        let invalid = |reason: &str| StoreError::InvalidOperation {
            store: self.name.clone(),
            operation: "declare_inner".to_string(),
            reason: reason.to_string(),
        };
        if !S::uses_structured_history() || !T::uses_structured_history() {
            return Err(invalid("not a structured Store").into());
        }
        let (Some(config), Some(password)) = (&self.config, &self.cached_password) else {
            return Err(invalid("Store not opened - call open() first").into());
        };
        let encryptor = PasswordEncryptor::new(
            password.clone(),
            self.name.clone(),
            self.transaction.database_id().to_string().as_bytes(),
        );
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let plaintext =
            wrapped_info::<T>(&wrapped_config).map_err(|_| invalid("invalid wrapped config"))?;
        let ciphertext = encryptor.with_key(|key| {
            Aes256Gcm::new_from_slice(key)
                .ok()
                .and_then(|cipher| cipher.encrypt(&nonce, plaintext.as_bytes()).ok())
                .ok_or_else(|| invalid("failed to encrypt wrapped config").into())
        })?;
        drop(plaintext);
        let config = PasswordStoreConfig {
            encryption: config.encryption.clone(),
            wrapped_config: EncryptedFragment {
                ciphertext,
                nonce: nonce.to_vec(),
            },
        };
        self.set_config(config.clone().into()).await?;
        Ok(PasswordStore {
            name: self.name,
            transaction: self.transaction,
            config: Some(config),
            cached_password: self.cached_password,
            _phantom: PhantomData,
        })
    }

    /// Identify the inner Type of one contribution, from the protected metadata in
    /// that contribution's own history.
    ///
    /// Requires the unlocked Store. Details are not included in errors. See
    /// [`Transaction::inspect_contribution`] for the public wrapper Type.
    pub async fn inspect_contribution(&self, entry: &ID) -> Result<Option<ContributionType>> {
        if !self.is_open() {
            return Err(StoreError::InvalidOperation {
                store: self.name.clone(),
                operation: "inspect_contribution".to_string(),
                reason: "Store not opened - call open() first".to_string(),
            }
            .into());
        }
        self.transaction
            .inspect_wrapped(&self.name, entry, declares_inner)
            .await
    }

    #[cfg(all(test, unix, feature = "service-read-v1"))]
    pub(crate) fn fold_test_encryptor(&self) -> Box<dyn Encryptor> {
        Box::new(PasswordEncryptor::new(
            self.cached_password.clone().expect("open test Store"),
            self.name.clone(),
            self.transaction.database_id().to_string().as_bytes(),
        ))
    }

    /// Check if the store is currently unlocked (password cached)
    pub fn is_open(&self) -> bool {
        self.state() == PasswordStoreState::Unlocked
    }

    /// Check if the store is initialized (has encryption configuration)
    pub fn is_initialized(&self) -> bool {
        self.state() != PasswordStoreState::Uninitialized
    }

    /// Get the wrapped store, providing transparent encryption.
    ///
    /// Returns the inner `S` store instance that transparently encrypts data
    /// on write and decrypts on read. The wrapped store is unaware of
    /// encryption — all crypto operations are handled by an encryptor
    /// registered with the transaction during `open()` or `initialize()`.
    ///
    /// # Errors
    /// - Returns error if store is not opened (call `open()` first)
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use eidetica::{Instance, backend::database::InMemory, crdt::Doc, Database};
    /// # use eidetica::store::{PasswordStore, DocStore};
    /// # use eidetica::auth::generate_keypair;
    /// # async fn example() -> eidetica::Result<()> {
    /// # let backend = InMemory::new();
    /// # let instance = Instance::open_backend(Box::new(backend)).await?;
    /// # let (private_key, _) = generate_keypair();
    /// # let db = Database::create(&instance, private_key, Doc::new()).await?;
    /// # let tx = db.new_transaction().await?;
    /// # let mut encrypted = tx.get_store::<PasswordStore<DocStore>>("test").await?;
    /// # encrypted.initialize("pass", Doc::new()).await?;
    /// # tx.commit().await?;
    /// # let tx2 = db.new_transaction().await?;
    /// let mut encrypted = tx2.get_store::<PasswordStore<DocStore>>("test").await?;
    /// encrypted.open("pass")?;
    ///
    /// let docstore = encrypted.inner().await?;
    /// docstore.set("key", "value").await?; // Automatically encrypted
    /// # Ok(())
    /// # }
    /// ```
    pub async fn inner(&self) -> Result<S> {
        if !self.is_open() {
            return Err(StoreError::InvalidOperation {
                store: self.name.clone(),
                operation: "inner".to_string(),
                reason: "Store not opened - call open() first".to_string(),
            }
            .into());
        }

        // Create the wrapped store. The transaction has an encryptor registered,
        // so it transparently decrypts on read and encrypts on commit.
        // We call S::load() directly, bypassing Transaction::get_store() type
        // checking, since type consistency was already verified in open().
        S::load(&self.transaction, self.name.clone()).await
    }
}

#[cfg(test)]
mod hardening_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn encryptor(store: &str) -> PasswordEncryptor {
        PasswordEncryptor::new(
            Password {
                salt: "MDEyMzQ1Njc4OUFCQ0RFRg".to_string(),
                password: "record-authentication".to_string(),
                argon2_m_cost: 8,
                argon2_t_cost: 1,
                argon2_p_cost: 1,
            },
            store.to_string(),
            b"database",
        )
    }

    #[test]
    fn record_keys_and_values_use_separate_domain_material() {
        let first = encryptor("first");
        let second = encryptor("second");
        let master = first
            .with_key(|key| Ok(<[u8; 32]>::try_from(key).unwrap()))
            .unwrap();
        assert_ne!(*first.record_key_material().unwrap(), master);
        assert_ne!(*first.record_value_material().unwrap(), master);
        assert_ne!(
            first.record_key_material().unwrap(),
            first.record_value_material().unwrap()
        );
        assert_eq!(
            *first.record_key_material().unwrap(),
            *second.record_key_material().unwrap()
        );
        assert_eq!(
            *first.record_value_material().unwrap(),
            *second.record_value_material().unwrap()
        );
    }

    #[test]
    fn encrypted_records_use_unique_nonces() {
        let encryptor = encryptor("first");
        let first = encryptor.encrypt_record(b"logical", b"plaintext").unwrap();
        let second = encryptor.encrypt_record(b"logical", b"plaintext").unwrap();

        assert_ne!(&first[..AES_GCM_NONCE_SIZE], &second[..AES_GCM_NONCE_SIZE]);
        assert_ne!(first, second);
    }

    #[test]
    fn encrypted_record_rejects_wrong_store_and_physical_key() {
        let first = encryptor("first");
        let second = encryptor("second");
        let physical_key = first.physical_record_key(b"logical").unwrap();
        let ciphertext = first.encrypt_record(b"logical", b"plaintext").unwrap();
        assert_eq!(
            first.decrypt_record(&physical_key, &ciphertext).unwrap(),
            (b"logical".to_vec(), b"plaintext".to_vec())
        );
        assert!(
            first
                .decrypt_record(&first.physical_record_key(b"other").unwrap(), &ciphertext)
                .is_err(),
            "ciphertext moved to another row must be rejected"
        );
        assert!(
            second.decrypt_record(&physical_key, &ciphertext).is_err(),
            "ciphertext from another Store must be rejected"
        );
    }

    #[test]
    fn encrypted_record_rejects_malformed_and_modified_ciphertext() {
        let encryptor = encryptor("first");
        let physical_key = encryptor.physical_record_key(b"logical").unwrap();
        let mut ciphertext = encryptor.encrypt_record(b"logical", b"plaintext").unwrap();

        assert!(
            encryptor
                .decrypt_record(&physical_key, &ciphertext[..AES_GCM_NONCE_SIZE - 1])
                .is_err()
        );
        *ciphertext.last_mut().unwrap() ^= 1;
        assert!(
            encryptor
                .decrypt_record(&physical_key, &ciphertext)
                .is_err()
        );
    }

    #[test]
    fn wrapped_info_reserves_fixed_json_budget_and_refuses_overflow() {
        use crate::{
            crdt::Lww,
            store::{DocStore, StructuredStore, schema::StructuredType},
        };

        const fn escaped_exact_4096() -> [u8; 4086] {
            let mut bytes = [b'e'; 4086];
            // `"`, `\`, `\n` expand to 2 bytes each; `\0` expands to 6 (`\u0000`).
            // 2 quotes + 12 escaped bytes + 4082 ASCII bytes = 4096 JSON bytes.
            bytes[0] = b'"';
            bytes[1] = b'\\';
            bytes[2] = b'\n';
            bytes[3] = 0;
            bytes
        }
        const fn escaped_over_4096() -> [u8; 4094] {
            let mut bytes = [b'r'; 4094];
            // Raw length is 4094, but `"` expands to `\"` -> 4097 JSON bytes.
            bytes[4093] = b'"';
            bytes
        }
        const PLAIN_4096_BYTES: [u8; 4094] = [b'p'; 4094];
        const ESCAPED_4096_BYTES: [u8; 4086] = escaped_exact_4096();
        const PLAIN_4097_BYTES: [u8; 4095] = [b'q'; 4095];
        const ESCAPED_4097_BYTES: [u8; 4094] = escaped_over_4096();
        const CTRL_4100_BYTES: [u8; 683] = [0; 683];

        macro_rules! budget_type {
            ($name:ident, $id:expr) => {
                struct $name;
                impl StructuredType for $name {
                    const TYPE_ID: &'static str = $id;
                    type Data = Lww<u64>;
                    fn grammar(_: &[Doc]) -> Result<Doc> {
                        Ok(Doc::new())
                    }
                }
            };
        }

        budget_type!(Short, "a");
        budget_type!(Medium, "private:a-much-longer-application-name:v0.2");
        budget_type!(
            MaxPlain,
            match std::str::from_utf8(&PLAIN_4096_BYTES) {
                Ok(s) => s,
                Err(_) => unreachable!(),
            }
        );
        budget_type!(
            MaxEscaped,
            match std::str::from_utf8(&ESCAPED_4096_BYTES) {
                Ok(s) => s,
                Err(_) => unreachable!(),
            }
        );
        budget_type!(
            OverPlain,
            match std::str::from_utf8(&PLAIN_4097_BYTES) {
                Ok(s) => s,
                Err(_) => unreachable!(),
            }
        );
        budget_type!(
            OverEscaped,
            match std::str::from_utf8(&ESCAPED_4097_BYTES) {
                Ok(s) => s,
                Err(_) => unreachable!(),
            }
        );
        budget_type!(
            OverControl,
            match std::str::from_utf8(&CTRL_4100_BYTES) {
                Ok(s) => s,
                Err(_) => unreachable!(),
            }
        );

        assert_eq!(serde_json::to_vec(MaxPlain::TYPE_ID).unwrap().len(), 4096);
        assert_eq!(serde_json::to_vec(MaxEscaped::TYPE_ID).unwrap().len(), 4096);
        assert_eq!(serde_json::to_vec(OverPlain::TYPE_ID).unwrap().len(), 4097);
        assert_eq!(
            serde_json::to_vec(OverEscaped::TYPE_ID).unwrap().len(),
            4097
        );
        assert_eq!(
            serde_json::to_vec(OverControl::TYPE_ID).unwrap().len(),
            4100
        );

        // Compute exact config sizes that hit a 512-byte padded boundary (4608)
        // and one byte past it (4609), plus an empty config and an unpadded-512 edge.
        let mut probe = Doc::new();
        probe.set("label", "");
        let probe_len = serde_json::to_vec(&WrappedStoreInfoRef {
            type_id: MaxPlain::TYPE_ID,
            config: &probe,
        })
        .unwrap()
        .len();
        let exact_block_fill = probe_len.next_multiple_of(WRAPPED_INFO_BLOCK) - probe_len;

        let mut configs = vec![Doc::new()];
        for fill in [425, exact_block_fill, exact_block_fill + 1] {
            let mut cfg = Doc::new();
            cfg.set("label", "x".repeat(fill));
            configs.push(cfg);
        }

        for cfg in &configs {
            let encoded = [
                (
                    Short::TYPE_ID,
                    wrapped_info::<StructuredStore<Short>>(cfg).unwrap(),
                ),
                (
                    Medium::TYPE_ID,
                    wrapped_info::<StructuredStore<Medium>>(cfg).unwrap(),
                ),
                (
                    MaxPlain::TYPE_ID,
                    wrapped_info::<StructuredStore<MaxPlain>>(cfg).unwrap(),
                ),
                (
                    MaxEscaped::TYPE_ID,
                    wrapped_info::<StructuredStore<MaxEscaped>>(cfg).unwrap(),
                ),
            ];
            let expected_len = encoded[0].1.as_bytes().len();
            assert_eq!(expected_len % WRAPPED_INFO_BLOCK, 0);
            for (expected_type, bytes) in &encoded {
                assert_eq!(bytes.as_bytes().len(), expected_len);
                let parsed: WrappedStoreInfo = serde_json::from_slice(bytes.as_bytes()).unwrap();
                assert_eq!(parsed.type_id, *expected_type);
                assert_eq!(parsed.config, *cfg);
            }
        }

        // Exact block boundary check: exact_block_fill stays in the lower block,
        // +1 advances to the next block uniformly across all valid Types.
        let at_edge = wrapped_info::<StructuredStore<MaxEscaped>>(&configs[2])
            .unwrap()
            .as_bytes()
            .len();
        let past_edge = wrapped_info::<StructuredStore<Short>>(&configs[3])
            .unwrap()
            .as_bytes()
            .len();
        assert_eq!(past_edge, at_edge + WRAPPED_INFO_BLOCK);

        // Over-4096 encoded Types (plain, escaped, and control-char) are refused
        // without echoing the Type identifier.
        for (error, needle) in [
            (
                wrapped_info::<StructuredStore<OverPlain>>(&configs[0])
                    .err()
                    .unwrap(),
                "qqqq",
            ),
            (
                wrapped_info::<StructuredStore<OverEscaped>>(&configs[0])
                    .err()
                    .unwrap(),
                "rrrr",
            ),
            (
                wrapped_info::<StructuredStore<OverControl>>(&configs[0])
                    .err()
                    .unwrap(),
                "\\u0000",
            ),
        ] {
            let text = format!("{error} {error:?}");
            assert!(!text.contains(needle), "{text}");
        }

        // Non-structured PasswordStore metadata remains unpadded for compatibility.
        let legacy = wrapped_info::<DocStore>(&Doc::new()).unwrap();
        assert!(legacy.as_bytes().len() < WRAPPED_INFO_BLOCK);
    }
}
