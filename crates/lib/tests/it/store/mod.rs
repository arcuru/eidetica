//! Subtree integration tests
//!
//! This module tests subtree functionality including Doc, YDoc, and Table operations.
//! Tests are organized by subtree type and integration scenarios for better maintainability.

mod crdt_table;
mod docstore_operations;
pub mod helpers;
mod index_store;
mod integration;
mod list_store;
mod password_store;
mod registration_boundary;
mod structured;
mod table_operations;
mod ydoc_operations;
