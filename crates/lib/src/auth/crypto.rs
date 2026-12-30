//! Cryptographic operations for Eidetica authentication
//!
//! This module provides signature generation and verification for authenticating
//! entries in the database. The `PublicKey` and `PrivateKey` enums enable
//! crypto-agility by dispatching to algorithm-specific implementations.

use std::sync::Arc;

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Digest, Sha512, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ml_dsa::pkcs8::{
    DecodePrivateKey, PrivateKeyInfoRef,
    der::{
        Encode, TagMode, TagNumber,
        asn1::{ContextSpecific, OctetStringRef},
    },
    spki::AssociatedAlgorithmIdentifier,
};
use ml_dsa::{Keypair, MlDsa44, signature::RandomizedSigner};
use rand::Rng;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::errors::AuthError;
use crate::{Entry, Error};

/// Size of Ed25519 public keys in bytes
pub const ED25519_PUBLIC_KEY_SIZE: usize = 32;

/// Size of Ed25519 private keys in bytes
pub const ED25519_PRIVATE_KEY_SIZE: usize = 32;

/// Size of Ed25519 signatures in bytes
pub const ED25519_SIGNATURE_SIZE: usize = 64;

/// Size of authentication challenges in bytes
pub const CHALLENGE_SIZE: usize = 32;

const ML_DSA_44_PUBLIC_KEY_SIZE: usize = 1312;
const ML_DSA_44_PRIVATE_KEY_SIZE: usize = 54;

// ==================== Algorithm-Agnostic Key Types ====================

/// Algorithm to use when explicitly generating a signing key.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SigningAlgorithm {
    /// The default Eidetica signing algorithm.
    #[default]
    Ed25519,
    /// Pure FIPS 204 ML-DSA-44, with an empty context.
    MlDsa44,
}

impl SigningAlgorithm {
    const fn tag(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa44 => "ml-dsa-44",
        }
    }

    fn from_tag(tag: &str) -> Result<Self, AuthError> {
        match tag {
            "ed25519" => Ok(Self::Ed25519),
            "ml-dsa-44" => Ok(Self::MlDsa44),
            _ => Err(AuthError::InvalidKeyFormat {
                reason: format!("Unknown key algorithm prefix: '{tag}'"),
            }),
        }
    }
}

fn split_key(s: &str) -> Result<(SigningAlgorithm, &str), AuthError> {
    let (tag, data) = s
        .split_once(':')
        .ok_or_else(|| AuthError::InvalidKeyFormat {
            reason: "Expected 'algorithm:key' format".to_string(),
        })?;
    Ok((SigningAlgorithm::from_tag(tag)?, data))
}

fn invalid_base64(error: base64ct::Error) -> AuthError {
    AuthError::InvalidKeyFormat {
        reason: format!("Invalid base64 for key: {error}"),
    }
}

/// Algorithm-agnostic public key for signature verification.
///
/// The Ed25519 key stays inline. ML-DSA-44 stores its canonical bytes behind
/// an indirection and expands them only for verification.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PublicKey {
    /// Ed25519 public key (32 bytes)
    Ed25519(VerifyingKey),
    /// Canonical raw FIPS 204 public key (1312 bytes).
    MlDsa44(Arc<[u8; ML_DSA_44_PUBLIC_KEY_SIZE]>),
}

impl PublicKey {
    /// Verify a signature over the given data.
    ///
    /// Returns `Ok(())` if the signature is valid, or `Err` if verification
    /// fails for any reason (malformed signature, wrong key, etc.).
    pub fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), AuthError> {
        match self {
            PublicKey::Ed25519(key) => {
                let sig_array: [u8; ED25519_SIGNATURE_SIZE] = signature
                    .try_into()
                    .map_err(|_| AuthError::InvalidSignature)?;
                let sig = Signature::from_bytes(&sig_array);
                key.verify(data, &sig)
                    .map_err(|_| AuthError::InvalidSignature)
            }
            PublicKey::MlDsa44(bytes) => {
                let signature = ml_dsa::Signature::<MlDsa44>::try_from(signature)
                    .map_err(|_| AuthError::InvalidSignature)?;
                let key = ml_dsa::VerifyingKey::<MlDsa44>::decode(bytes.as_ref().into());
                ml_dsa::Verifier::verify(&key, data, &signature)
                    .map_err(|_| AuthError::InvalidSignature)
            }
        }
    }

    /// Format the public key as a prefixed string (e.g. `"ed25519:base64..."`).
    pub fn to_prefixed_string(&self) -> String {
        let encoded = match self {
            PublicKey::Ed25519(key) => Base64::encode_string(key.as_bytes()),
            PublicKey::MlDsa44(key) => Base64::encode_string(key.as_ref()),
        };
        format!("{}:{encoded}", self.algorithm())
    }

    /// Parse a public key from a prefixed string (e.g. `"ed25519:base64..."`).
    pub fn from_prefixed_string(s: &str) -> Result<Self, AuthError> {
        let (algorithm, key_data) = split_key(s)?;
        match algorithm {
            SigningAlgorithm::Ed25519 => {
                let mut bytes = [0; ED25519_PUBLIC_KEY_SIZE];
                let key_array: &[u8; ED25519_PUBLIC_KEY_SIZE] =
                    Base64::decode(key_data, &mut bytes)
                        .map_err(invalid_base64)?
                        .try_into()
                        .map_err(|_| AuthError::InvalidKeyFormat {
                            reason: format!(
                                "Ed25519 public key must be {ED25519_PUBLIC_KEY_SIZE} bytes"
                            ),
                        })?;
                let verifying_key = VerifyingKey::from_bytes(key_array).map_err(|e| {
                    AuthError::KeyParsingFailed {
                        reason: e.to_string(),
                    }
                })?;
                Ok(PublicKey::Ed25519(verifying_key))
            }
            SigningAlgorithm::MlDsa44 => {
                let mut bytes = [0; ML_DSA_44_PUBLIC_KEY_SIZE];
                let key: [u8; ML_DSA_44_PUBLIC_KEY_SIZE] = Base64::decode(key_data, &mut bytes)
                    .map_err(invalid_base64)?
                    .try_into()
                    .map_err(|_| AuthError::InvalidKeyFormat {
                        reason: format!(
                            "ML-DSA-44 public key must be {ML_DSA_44_PUBLIC_KEY_SIZE} bytes"
                        ),
                    })?;
                Ok(PublicKey::MlDsa44(Arc::new(key)))
            }
        }
    }

    /// Generate a random public key.
    ///
    /// Creates a fresh Ed25519 keypair and returns only the public key,
    /// discarding the private key.
    pub fn random() -> Self {
        PrivateKey::generate().public_key()
    }

    /// Get the algorithm name for this key.
    pub fn algorithm(&self) -> &'static str {
        match self {
            PublicKey::Ed25519(_) => SigningAlgorithm::Ed25519,
            PublicKey::MlDsa44(_) => SigningAlgorithm::MlDsa44,
        }
        .tag()
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_prefixed_string())
    }
}

/// Serializes as the prefixed string format (e.g. `"ed25519:base64..."`).
impl Serialize for PublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_prefixed_string())
    }
}

/// Deserializes from the prefixed string format (e.g. `"ed25519:base64..."`).
impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        PublicKey::from_prefixed_string(&s).map_err(serde::de::Error::custom)
    }
}

/// Algorithm-agnostic signing key for creating signatures.
///
/// Wraps algorithm-specific signing key types in a single enum.
/// Secret material is volatile-zeroed on drop via the inner key types'
/// [`ZeroizeOnDrop`] implementations.
#[non_exhaustive]
#[derive(Clone)]
#[expect(
    clippy::large_enum_variant,
    reason = "preserve the public inline Ed25519 variant"
)]
pub enum PrivateKey {
    /// Ed25519 signing key (32 bytes)
    Ed25519(SigningKey),
    /// ML-DSA-44 signing key, shared by cloned signer handles.
    MlDsa44(Arc<ml_dsa::SigningKey<MlDsa44>>),
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrivateKey::Ed25519(_) => f.write_str("PrivateKey::Ed25519([REDACTED])"),
            PrivateKey::MlDsa44(_) => f.write_str("PrivateKey::MlDsa44([REDACTED])"),
        }
    }
}

impl PrivateKey {
    /// Sign the given data and return the raw signature bytes.
    ///
    /// # Panics
    /// Panics if signing fails. Use [`Self::try_sign`] to handle failures, such
    /// as unavailable OS randomness for ML-DSA-44.
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.try_sign(data).expect("signing failed")
    }

    /// Sign the given data, returning an error if signing fails.
    pub fn try_sign(&self, data: &[u8]) -> Result<Vec<u8>, AuthError> {
        match self {
            PrivateKey::Ed25519(key) => {
                let signature: Signature = key.sign(data);
                Ok(signature.to_bytes().to_vec())
            }
            PrivateKey::MlDsa44(key) => key
                .expanded_key()
                .try_sign_with_rng(&mut getrandom::SysRng, data)
                .map(|signature| signature.encode().to_vec())
                .map_err(|_| AuthError::SigningFailed),
        }
    }

    /// Derive the corresponding public key.
    pub fn public_key(&self) -> PublicKey {
        match self {
            PrivateKey::Ed25519(key) => PublicKey::Ed25519(key.verifying_key()),
            PrivateKey::MlDsa44(key) => {
                PublicKey::MlDsa44(Arc::new(key.verifying_key().encode().into()))
            }
        }
    }

    /// Generate a new key using the default algorithm (Ed25519).
    pub fn generate() -> Self {
        PrivateKey::Ed25519(SigningKey::generate(&mut OsRng))
    }

    /// Generate a key for the selected algorithm using the OS random source.
    pub fn generate_with_algorithm(algorithm: SigningAlgorithm) -> Result<Self, AuthError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|error| AuthError::KeyGenerationFailed {
            reason: error.to_string(),
        })?;
        Ok(match algorithm {
            SigningAlgorithm::Ed25519 => Self::Ed25519(SigningKey::from_bytes(&seed)),
            SigningAlgorithm::MlDsa44 => {
                Self::MlDsa44(Arc::new(ml_dsa::SigningKey::from_seed((&*seed).into())))
            }
        })
    }

    /// Export the algorithm's private key encoding (for encryption/storage).
    ///
    /// Ed25519 uses a raw 32-byte seed; ML-DSA-44 uses seed-only PKCS#8 DER.
    ///
    /// The returned buffer is wrapped in [`Zeroizing`] so the key material
    /// is automatically cleared from memory when dropped.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            PrivateKey::Ed25519(key) => Zeroizing::new(key.to_bytes().to_vec()),
            PrivateKey::MlDsa44(key) => encode_ml_dsa_private_key(key),
        }
    }

    /// Reconstruct a private key from its encoded bytes and an algorithm identifier.
    pub fn from_bytes(algorithm: &str, bytes: &[u8]) -> Result<Self, AuthError> {
        Self::decode(SigningAlgorithm::from_tag(algorithm)?, bytes)
    }

    fn decode(algorithm: SigningAlgorithm, bytes: &[u8]) -> Result<Self, AuthError> {
        match algorithm {
            SigningAlgorithm::Ed25519 => {
                let key_array: &[u8; ED25519_PRIVATE_KEY_SIZE] =
                    bytes.try_into().map_err(|_| AuthError::InvalidKeyFormat {
                        reason: format!(
                            "Ed25519 private key must be {ED25519_PRIVATE_KEY_SIZE} bytes, got {}",
                            bytes.len()
                        ),
                    })?;
                Ok(PrivateKey::Ed25519(SigningKey::from_bytes(key_array)))
            }
            SigningAlgorithm::MlDsa44 => {
                let invalid_der = || AuthError::InvalidKeyFormat {
                    reason: "Expected canonical ML-DSA-44 seed-only PKCS#8 DER".to_string(),
                };
                if bytes.len() != ML_DSA_44_PRIVATE_KEY_SIZE {
                    return Err(invalid_der());
                }
                let key = ml_dsa::SigningKey::<MlDsa44>::from_pkcs8_der(bytes)
                    .map_err(|_| invalid_der())?;
                if *encode_ml_dsa_private_key(&key) != bytes {
                    return Err(invalid_der());
                }
                Ok(PrivateKey::MlDsa44(Arc::new(key)))
            }
        }
    }

    /// Format the private key as a prefixed string (e.g. `"ed25519:base64..."`).
    ///
    /// The returned string is wrapped in [`Zeroizing`] so the key material
    /// is automatically cleared from memory when dropped.
    pub fn to_prefixed_string(&self) -> Zeroizing<String> {
        let bytes = self.to_bytes();
        let encoded = Zeroizing::new(Base64::encode_string(&bytes));
        Zeroizing::new(format!("{}:{}", self.algorithm(), *encoded))
    }

    /// Parse a private key from a prefixed string (e.g. `"ed25519:base64..."`).
    pub fn from_prefixed_string(s: &str) -> Result<Self, AuthError> {
        let (algorithm, key_data) = split_key(s)?;
        let mut bytes = Zeroizing::new([0; ML_DSA_44_PRIVATE_KEY_SIZE]);
        let bytes = Base64::decode(key_data, &mut bytes[..]).map_err(invalid_base64)?;
        Self::decode(algorithm, bytes)
    }

    /// Get the algorithm name for this key.
    pub fn algorithm(&self) -> &'static str {
        match self {
            PrivateKey::Ed25519(_) => SigningAlgorithm::Ed25519,
            PrivateKey::MlDsa44(_) => SigningAlgorithm::MlDsa44,
        }
        .tag()
    }
}

// RFC 9881 seed-only choice. Use the DER codec with zeroizing destination
// buffers, including for the intermediate context-specific seed field.
fn encode_ml_dsa_private_key(key: &ml_dsa::SigningKey<MlDsa44>) -> Zeroizing<Vec<u8>> {
    let mut seed_der = Zeroizing::new([0u8; 34]);
    let seed = ContextSpecific {
        tag_mode: TagMode::Implicit,
        tag_number: TagNumber(0),
        value: OctetStringRef::new(key.as_seed()).expect("32-byte seed"),
    }
    .encode_to_slice(&mut seed_der[..])
    .expect("34-byte DER seed");
    let info = PrivateKeyInfoRef::new(
        MlDsa44::ALGORITHM_IDENTIFIER,
        OctetStringRef::new(seed).expect("DER seed size"),
    );
    let mut der = Zeroizing::new(vec![0u8; ML_DSA_44_PRIVATE_KEY_SIZE]);
    info.encode_to_slice(&mut der)
        .expect("54-byte seed-only PKCS#8");
    der
}

/// Zeroization is handled by the inner key types' `Drop` impls.
/// For Ed25519, the `zeroize` feature on `ed25519-dalek` ensures
/// `SigningKey::Drop` uses volatile writes to clear the secret bytes.
///
/// **Invariant:** all inner key types must implement [`ZeroizeOnDrop`].
impl ZeroizeOnDrop for PrivateKey {}

/// Serializes as the prefixed string format (e.g. `"ed25519:base64..."`).
impl Serialize for PrivateKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_prefixed_string())
    }
}

/// Deserializes from the prefixed string format (e.g. `"ed25519:base64..."`).
impl<'de> Deserialize<'de> for PrivateKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = Zeroizing::new(String::deserialize(deserializer)?);
        PrivateKey::from_prefixed_string(&s).map_err(serde::de::Error::custom)
    }
}

// ==================== Free Functions ====================

/// Generate a new keypair using the default algorithm (Ed25519).
///
/// Returns a `(PrivateKey, PublicKey)` tuple. Uses the operating system's
/// cryptographically secure random number generator.
pub fn generate_keypair() -> (PrivateKey, PublicKey) {
    let key = PrivateKey::generate();
    let pubkey = key.public_key();
    (key, pubkey)
}

/// Sign an entry and return a base64-encoded signature string.
///
/// Accepts the algorithm-agnostic `PrivateKey` enum.
pub fn sign_entry(entry: &Entry, signing_key: &PrivateKey) -> Result<String, Error> {
    Ok(Base64::encode_string(
        &signing_key.try_sign(&entry.signing_bytes()?)?,
    ))
}

/// Verify an entry's signature using an algorithm-agnostic `PublicKey`.
///
/// Returns `Ok(())` if the signature is valid, or `Err(AuthError)` if
/// verification fails (missing signature, malformed data, or wrong key).
pub fn verify_entry_signature(entry: &Entry, public_key: &PublicKey) -> Result<(), AuthError> {
    let signature_base64 = entry
        .auth()
        .signature
        .as_ref()
        .ok_or(AuthError::InvalidSignature)?;

    let signature_bytes =
        Base64::decode_vec(signature_base64).map_err(|_| AuthError::InvalidSignature)?;

    let signing_bytes = entry
        .signing_bytes()
        .map_err(|e| AuthError::InvalidAuthConfiguration {
            reason: format!("Failed to get signing bytes: {e}"),
        })?;

    public_key.verify(&signing_bytes, &signature_bytes)
}

/// Sign data and return a base64-encoded signature.
///
/// # Panics
/// Panics on signing failure. Use [`PrivateKey::try_sign`] to handle errors.
pub fn sign_data(data: impl AsRef<[u8]>, signing_key: &PrivateKey) -> String {
    let sig_bytes = signing_key.sign(data.as_ref());
    Base64::encode_string(&sig_bytes)
}

/// Generate random challenge bytes for authentication
///
/// Generates 32 bytes of cryptographically secure random data using
/// `rand::rngs::OsRng` for use in challenge-response authentication protocols.
/// The challenge serves as a nonce to prevent replay attacks during handshakes.
///
/// # Security
/// Uses `OsRng` which provides the highest quality randomness available on the
/// platform by interfacing directly with the operating system's random number
/// generator (e.g., `/dev/urandom` on Unix systems, `CryptGenRandom` on Windows).
///
/// # Example
/// ```rust,ignore
/// use eidetica::auth::crypto::generate_challenge;
///
/// let challenge = generate_challenge();
/// assert_eq!(challenge.len(), 32);
/// ```
pub fn generate_challenge() -> Vec<u8> {
    let mut challenge = vec![0u8; CHALLENGE_SIZE];
    OsRng.fill(&mut challenge[..]);
    challenge
}

/// Create a challenge response by signing a challenge
///
/// Signs the challenge with the given key and returns the raw signature bytes.
/// This is used in sync handshake protocols where the signature needs to be
/// transmitted as binary data rather than base64 strings.
///
/// # Arguments
/// * `challenge` - The challenge bytes to sign
/// * `signing_key` - The private key to sign with
///
/// # Returns
/// Raw signature bytes (not base64 encoded)
///
/// # Panics
/// Panics on signing failure. Use [`PrivateKey::try_sign`] to handle errors.
pub fn create_challenge_response(challenge: impl AsRef<[u8]>, signing_key: &PrivateKey) -> Vec<u8> {
    signing_key.sign(challenge.as_ref())
}

/// Verify a challenge response
///
/// Verifies that the given response bytes are a valid signature of the challenge
/// using the provided public key.
///
/// # Arguments
/// * `challenge` - The original challenge bytes
/// * `response` - The signature bytes to verify
/// * `public_key` - The public key to verify against
///
/// # Errors
/// Returns `AuthError::InvalidSignature` if the signature is malformed or does not match.
///
/// # Example
/// ```rust,ignore
/// use eidetica::auth::crypto::{generate_challenge, create_challenge_response, verify_challenge_response};
///
/// let challenge = generate_challenge();
/// let response = create_challenge_response(&challenge, &signing_key);
///
/// match verify_challenge_response(&challenge, &response, &public_key) {
///     Ok(()) => println!("Signature verified"),
///     Err(e) => println!("Verification failed: {}", e),
/// }
/// ```
pub fn verify_challenge_response(
    challenge: impl AsRef<[u8]>,
    response: impl AsRef<[u8]>,
    public_key: &PublicKey,
) -> Result<(), AuthError> {
    public_key.verify(challenge.as_ref(), response.as_ref())
}

// Ed25519ph keeps this proof distinct even from a signature over arbitrary
// challenge bytes returned by an ordinary (including older) peer handshake.
const SYNC_RECIPIENT_CONTEXT: &[u8] = b"eidetica sync recipient v1";

pub(crate) fn sign_sync_recipient(binding: &[u8; 32], key: &PrivateKey) -> Option<Vec<u8>> {
    match key {
        // The v1 channel proof is specifically Ed25519ph, not an ordinary signature.
        PrivateKey::MlDsa44(_) => None,
        PrivateKey::Ed25519(key) => Some(
            key.sign_prehashed(
                Sha512::new_with_prefix(binding),
                Some(SYNC_RECIPIENT_CONTEXT),
            )
            .expect("fixed context is within the Ed25519ph length bound")
            .to_bytes()
            .to_vec(),
        ),
    }
}

pub(crate) fn verify_sync_recipient(
    binding: &[u8; 32],
    response: &[u8],
    expected: &PublicKey,
) -> Result<(), AuthError> {
    match expected {
        PublicKey::MlDsa44(_) => Err(AuthError::InvalidSignature),
        PublicKey::Ed25519(key) => {
            let signature =
                Signature::from_slice(response).map_err(|_| AuthError::InvalidSignature)?;
            key.verify_prehashed_strict(
                Sha512::new_with_prefix(binding),
                Some(SYNC_RECIPIENT_CONTEXT),
                &signature,
            )
            .map_err(|_| AuthError::InvalidSignature)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::types::{AuthInfo, SigKey};

    #[test]
    fn recipient_proof_binds_channel_key_and_signature_mode() {
        let (device, key) = generate_keypair();
        let binding = [7; 32];
        let proof = sign_sync_recipient(&binding, &device).unwrap();
        let other = PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44).unwrap();
        assert!(sign_sync_recipient(&binding, &other).is_none());
        assert!(verify_sync_recipient(&binding, &proof, &other.public_key()).is_err());
        verify_sync_recipient(&binding, &proof, &key).unwrap();
        assert!(verify_sync_recipient(&[8; 32], &proof, &key).is_err());
        assert!(verify_sync_recipient(&binding, &proof, &PublicKey::random()).is_err());
        assert!(verify_sync_recipient(&binding, &device.sign(&binding), &key).is_err());
    }

    #[test]
    fn test_keypair_generation() {
        let (signing_key, verifying_key) = generate_keypair();

        // Test signing and verification
        let test_data = b"hello world";
        let signature = sign_data(test_data, &signing_key);
        let sig_bytes = Base64::decode_vec(&signature).unwrap();

        verifying_key.verify(test_data, &sig_bytes).unwrap();

        // Test with wrong data
        let wrong_data = b"goodbye world";
        assert!(verifying_key.verify(wrong_data, &sig_bytes).is_err());
    }

    #[test]
    fn test_key_formatting() {
        let (_, verifying_key) = generate_keypair();
        let formatted = verifying_key.to_string();

        assert!(formatted.starts_with("ed25519:"));

        // Should be able to parse it back
        let parsed = PublicKey::from_prefixed_string(&formatted);
        assert!(parsed.is_ok());
        assert_eq!(parsed.unwrap(), verifying_key);
    }

    #[test]
    fn test_entry_signing() {
        let (signing_key, verifying_key) = generate_keypair();

        // Create a test entry with auth info but no signature
        let entry = Entry::root_builder()
            .set_auth(
                AuthInfo::builder()
                    .key(SigKey::from_name("KEY_LAPTOP"))
                    .build(),
            )
            .build()
            .expect("Root entry should build successfully");

        // Sign the entry
        let signature = sign_entry(&entry, &signing_key).unwrap();

        // Set the signature on the entry
        let entry = entry.with_auth(|auth| auth.signature = Some(signature));

        // Verify the signature using algorithm-agnostic PublicKey
        verify_entry_signature(&entry, &verifying_key).unwrap();

        // Test with wrong key
        let (_, wrong_key) = generate_keypair();
        assert!(verify_entry_signature(&entry, &wrong_key).is_err());
    }

    #[test]
    fn test_challenge_generation() {
        let challenge1 = generate_challenge();
        let challenge2 = generate_challenge();

        // Should be CHALLENGE_SIZE bytes
        assert_eq!(challenge1.len(), CHALLENGE_SIZE);
        assert_eq!(challenge2.len(), CHALLENGE_SIZE);

        // Should be different each time
        assert_ne!(challenge1, challenge2);
    }

    #[test]
    fn test_challenge_response() {
        let (signing_key, verifying_key) = generate_keypair();
        let challenge = generate_challenge();

        // Create and verify challenge response
        let response = create_challenge_response(&challenge, &signing_key);

        // Response should be ED25519_SIGNATURE_SIZE bytes (Ed25519 signature)
        assert_eq!(response.len(), ED25519_SIGNATURE_SIZE);

        // Should verify correctly
        assert!(verify_challenge_response(&challenge, &response, &verifying_key).is_ok());

        // Should fail with wrong challenge
        let wrong_challenge = generate_challenge();
        assert!(verify_challenge_response(&wrong_challenge, &response, &verifying_key).is_err());

        // Should fail with wrong key
        let (_, wrong_pubkey) = generate_keypair();
        assert!(verify_challenge_response(&challenge, &response, &wrong_pubkey).is_err());
    }

    // ==================== PublicKey / PrivateKey Enum Tests ====================

    #[test]
    fn test_private_key_generate_and_sign() {
        let key = PrivateKey::generate();
        let pubkey = key.public_key();
        let data = b"hello world";

        let signature = key.sign(data);
        pubkey.verify(data, &signature).unwrap();

        // Wrong data should not verify
        assert!(pubkey.verify(b"wrong data", &signature).is_err());
    }

    #[test]
    fn test_public_key_prefixed_string_roundtrip() {
        let key = PrivateKey::generate();
        let pubkey = key.public_key();

        let formatted = pubkey.to_prefixed_string();
        assert!(formatted.starts_with("ed25519:"));

        let parsed = PublicKey::from_prefixed_string(&formatted).unwrap();
        assert_eq!(parsed, pubkey);
    }

    #[test]
    fn test_public_key_from_prefixed_string_invalid() {
        // Unknown prefix
        assert!(PublicKey::from_prefixed_string("rsa:abc").is_err());

        // No prefix
        assert!(PublicKey::from_prefixed_string("abc").is_err());

        // Invalid base64
        assert!(PublicKey::from_prefixed_string("ed25519:!!!invalid!!!").is_err());

        // Wrong length
        assert!(PublicKey::from_prefixed_string("ed25519:AAAA").is_err());
    }

    #[test]
    fn test_private_key_algorithm() {
        let key = PrivateKey::generate();
        assert_eq!(key.algorithm(), "ed25519");
        assert_eq!(key.public_key().algorithm(), "ed25519");
    }

    #[test]
    fn test_private_key_bytes_roundtrip() {
        let key = PrivateKey::generate();
        let bytes = key.to_bytes();
        let algorithm = key.algorithm();

        let restored = PrivateKey::from_bytes(algorithm, &bytes).unwrap();
        assert_eq!(
            key.public_key().to_prefixed_string(),
            restored.public_key().to_prefixed_string()
        );
    }

    #[test]
    fn test_private_key_from_bytes_invalid() {
        // Unknown algorithm
        assert!(PrivateKey::from_bytes("rsa", &[0u8; 32]).is_err());

        // Wrong length
        assert!(PrivateKey::from_bytes("ed25519", &[0u8; 16]).is_err());
    }

    #[test]
    fn test_private_key_prefixed_string_roundtrip() {
        let key = PrivateKey::generate();
        let formatted = key.to_prefixed_string();
        assert!(formatted.starts_with("ed25519:"));

        let restored = PrivateKey::from_prefixed_string(&formatted).unwrap();
        assert_eq!(
            key.public_key().to_prefixed_string(),
            restored.public_key().to_prefixed_string()
        );
    }

    #[test]
    fn test_private_key_from_prefixed_string_invalid() {
        // Unknown prefix
        assert!(PrivateKey::from_prefixed_string("rsa:abc").is_err());

        // No prefix
        assert!(PrivateKey::from_prefixed_string("abc").is_err());

        // Invalid base64
        assert!(PrivateKey::from_prefixed_string("ed25519:!!!invalid!!!").is_err());

        // Wrong length
        assert!(PrivateKey::from_prefixed_string("ed25519:AAAA").is_err());
    }

    #[test]
    fn test_private_key_serde_roundtrip() {
        let key = PrivateKey::generate();
        let pubkey_str = key.public_key().to_prefixed_string();

        let serialized = serde_json::to_string(&key).unwrap();
        // Should serialize as a prefixed string, same format as PublicKey
        assert!(serialized.starts_with("\"ed25519:"));

        let deserialized: PrivateKey = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized.public_key().to_prefixed_string(), pubkey_str);
    }

    #[test]
    fn test_private_key_debug_redacted() {
        let key = PrivateKey::generate();
        let debug_str = format!("{key:?}");
        assert_eq!(debug_str, "PrivateKey::Ed25519([REDACTED])");
        assert!(!debug_str.contains(&format!("{:?}", key.to_bytes())));
    }

    #[test]
    fn test_public_key_display() {
        let key = PrivateKey::generate();
        let pubkey = key.public_key();
        assert_eq!(format!("{pubkey}"), pubkey.to_prefixed_string());
    }

    #[test]
    fn test_public_key_verify_malformed_signature() {
        let key = PrivateKey::generate();
        let pubkey = key.public_key();

        // Too short
        assert!(pubkey.verify(b"data", &[0u8; 10]).is_err());

        // Wrong length
        assert!(pubkey.verify(b"data", &[0u8; 63]).is_err());

        // Correct length but invalid
        assert!(pubkey.verify(b"data", &[0u8; 64]).is_err());
    }

    #[test]
    fn test_public_key_serde_roundtrip() {
        let key = PrivateKey::generate();
        let pubkey = key.public_key();

        let serialized = serde_json::to_string(&pubkey).unwrap();
        // Should serialize as a plain prefixed string
        assert_eq!(serialized, format!("\"{}\"", pubkey.to_prefixed_string()));

        let deserialized: PublicKey = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, pubkey);
    }

    #[test]
    fn test_public_key_hash() {
        use std::collections::HashSet;

        let key1 = PrivateKey::generate();
        let key2 = PrivateKey::generate();
        let pubkey1 = key1.public_key();
        let pubkey2 = key2.public_key();

        let mut set = HashSet::new();
        set.insert(pubkey1.clone());
        set.insert(pubkey2.clone());
        set.insert(pubkey1.clone()); // duplicate

        assert_eq!(set.len(), 2);
        assert!(set.contains(&pubkey1));
        assert!(set.contains(&pubkey2));
    }

    #[test]
    fn test_public_key_display_matches_prefixed_string() {
        // PublicKey Display should produce the same format as to_prefixed_string()
        let (_, verifying_key) = generate_keypair();
        let formatted = verifying_key.to_string();
        assert_eq!(verifying_key.to_prefixed_string(), formatted);
    }

    #[test]
    fn test_private_key_sign_and_verify_roundtrip() {
        let (signing_key, verifying_key) = generate_keypair();

        let data = b"test data for signing";
        let sig_b64 = sign_data(data, &signing_key);
        let sig_bytes = signing_key.sign(data);

        // Verify via PublicKey enum
        verifying_key
            .verify(data, &Base64::decode_vec(&sig_b64).unwrap())
            .unwrap();
        verifying_key.verify(data, &sig_bytes).unwrap();
    }
}
