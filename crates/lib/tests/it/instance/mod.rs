//! Instance integration tests
//!
//! This module tests Instance functionality including database operations, tree management,
//! settings configuration, and basic operations. Tests are organized by functional area
//! for better maintainability.

mod basic_operations;
#[cfg(unix)]
mod credential_store;
mod database_management;
mod database_operations;
mod helpers;
mod settings_operations;
mod sync_integration;

mod blob_gc;
pub(crate) mod blob_storage;
