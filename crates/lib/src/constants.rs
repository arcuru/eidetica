//! Constants used throughout the Eidetica library.
//!
//! This module provides central definitions for internal strings and other constants
//! used within the library, especially for reserved subtree names.

/// Reserved subtree name for storing tree settings.
pub const SETTINGS: &str = "_settings";

/// Database setting for automatic author-clock entry timestamps.
pub(crate) const ENTRY_TIMESTAMPS: &str = "entry_timestamps";

/// Reserved subtree name for the subtree index/registry.
pub const INDEX: &str = "_index";

/// Reserved subtree name for marking root entries.
/// TODO: Improve root entry marking.
pub const ROOT: &str = "_root";

// Presence in the canonical genesis Entry excludes the root from network sync.
// A reader must deny unfamiliar payload versions too.
pub(crate) const LOCAL_ACCOUNT_STATE: &str = "_local_account_state";

/// System database name for Instance configuration and management
pub const INSTANCE: &str = "_instance";

/// System database name for user directory
pub const USERS: &str = "_users";

/// System database name for database tracking
pub const DATABASES: &str = "_databases";
