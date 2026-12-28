//! Sync integration tests
//!
//! This module tests Sync functionality including creation, loading,
//! and settings management.

mod auto_peer_registration_tests;
mod auto_sync_e2e_test;
mod auto_sync_relay_tests;
mod auto_sync_tests;
mod basic_operations;
mod bidirectional_sync_test;
mod blob_transfer;
mod blob_wanted;
mod bootstrap_concurrency_tests;
mod bootstrap_failure_tests;
mod bootstrap_metadata_tests;
mod bootstrap_open_mapping_tests;
mod bootstrap_sync_tests;
mod bootstrap_with_key_tests;
mod chat_simulation_test;
mod concurrent_store_creation_tests;
mod concurrent_writer_determinism_tests;
mod dag_sync_tests;
mod declarative_api_tests;
mod delegated_dependencies_tests;
mod device_id_tests;
mod failed_address_race_lifetime;
pub mod helpers;
mod http_transport_tests;
mod incremental_auth_tests;
mod integration_tests;
mod invariant_assertions_tests;
mod iroh_e2e_test;
mod iroh_ticket_target_tests;
mod iroh_transport_tests;
mod literal_keys;
mod manual_approval_test;
mod multi_transport_tests;
mod n_peer_convergence_tests;
mod partition_heal_tests;
mod peer_management_tests;
mod sim_delivery_control_tests;
mod sim_fault_tests;
mod sim_schedule_tests;
mod sync_enabled_security_tests;
mod sync_iroh_integration;
mod test_transport_peer_tracking;
mod ticket_sync_tests;
mod transport_auto_detection_tests;
mod transport_conformance;
mod transport_integration_tests;
mod unified_message_handling_tests;
mod verified_entries;
mod version_alignment_test;
