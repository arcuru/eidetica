//! Database management tests
//!
//! This module contains tests for AccountSession-level database discovery operations including
//! finding databases by name and handling multiple databases.
//!
//! Note: Instance-level database listing is internal. Use AccountSession::find_database for discovery.

use eidetica::crdt::Doc;

use super::helpers::*;
use crate::helpers::test_instance_with_user;

#[tokio::test]
async fn test_create_and_find_databases() {
    let (_db, mut user) = test_instance_with_user("test_user").await;

    // Create databases with names so we can find them
    let database1 = create_database_with_settings(&mut user, "Database1", "1.0").await;
    let database2 = create_database_with_settings(&mut user, "Database2", "1.0").await;

    // Verify both can be found by name
    let found1 = user
        .find_database("Database1")
        .await
        .expect("Should find Database1");
    assert_database_roots(&found1, &[&database1]);

    let found2 = user
        .find_database("Database2")
        .await
        .expect("Should find Database2");
    assert_database_roots(&found2, &[&database2]);
}

#[tokio::test]
async fn test_find_database() {
    let (_db, mut user) = test_instance_with_user("find_user").await;

    create_database_with_default_key(&mut user).await;
    let unique = create_database_with_settings(&mut user, "UniqueTree", "1.0").await;
    let duplicate1 = create_database_with_settings(&mut user, "DuplicateName", "1.0").await;
    let duplicate2 = create_database_with_settings(&mut user, "DuplicateName", "2.0").await;

    // Test: Find non-existent name
    assert_database_not_found(&user, "NonExistent").await;

    // Test: Find unique name
    let found_unique = user
        .find_database("UniqueTree")
        .await
        .expect("find_database failed");
    assert_database_roots(&found_unique, &[&unique]);
    assert_tree_name(&found_unique[0], "UniqueTree").await;

    // Test: Find duplicate name
    let found_duplicate = user
        .find_database("DuplicateName")
        .await
        .expect("find_database failed");
    assert_database_roots(&found_duplicate, &[&duplicate1, &duplicate2]);

    // Check if both found trees have the name "DuplicateName"
    assert_tree_names_in_collection(&found_duplicate, &["DuplicateName"]).await;
}

#[tokio::test]
async fn test_find_database_edge_cases() {
    // Test: Database with trees but none matching
    let (_db, mut user) = test_instance_with_user("edge_user").await;
    create_database_with_settings(&mut user, "ExistingTree", "1.0").await;
    assert_database_not_found(&user, "NonMatchingName").await;
}

#[tokio::test]
async fn test_multiple_named_trees() {
    let (_db, mut user) = test_instance_with_user("multi_user").await;

    // Use helper to create multiple trees with specific names
    let names = &["Alpha", "Beta", "Gamma", "Delta"];
    let trees = create_multiple_named_trees(&mut user, names).await;

    assert_eq!(trees.len(), names.len());
    assert_tree_names_in_collection(&trees, names).await;

    // Verify each tree can be found individually
    for (name, tree) in names.iter().zip(&trees) {
        let found = user.find_database(name).await.expect("Failed to find tree");
        assert_database_roots(&found, &[tree]);
        assert_tree_name(&found[0], name).await;
    }
}

#[tokio::test]
async fn test_tree_management_with_complex_scenarios() {
    let (_db, mut user) = test_instance_with_user("complex_user").await;

    // Create trees with overlapping names and different versions
    let tree1 = create_database_with_settings(&mut user, "MyApp", "1.0").await;
    let tree2 = create_database_with_settings(&mut user, "MyApp", "2.0").await;
    let tree3 = create_database_with_settings(&mut user, "MyApp", "2.1").await;
    let tree4 = create_database_with_settings(&mut user, "OtherApp", "1.0").await;

    // Test finding by name (should return multiple versions)
    let myapp_trees = user
        .find_database("MyApp")
        .await
        .expect("Failed to find MyApp trees");
    assert_database_roots(&myapp_trees, &[&tree1, &tree2, &tree3]);

    let otherapp_trees = user
        .find_database("OtherApp")
        .await
        .expect("Failed to find OtherApp trees");
    assert_database_roots(&otherapp_trees, &[&tree4]);

    // Verify each tree has correct settings
    assert_tree_settings(&tree1, &[("name", "MyApp"), ("version", "1.0")]).await;
    assert_tree_settings(&tree2, &[("name", "MyApp"), ("version", "2.0")]).await;
    assert_tree_settings(&tree3, &[("name", "MyApp"), ("version", "2.1")]).await;
    assert_tree_settings(&tree4, &[("name", "OtherApp"), ("version", "1.0")]).await;
}

#[tokio::test]
async fn test_concurrent_tree_creation() {
    let (_db, mut user) = test_instance_with_user("concurrent_user").await;

    // Use helper to test concurrent operations
    let concurrent_trees = create_databases_with_profiles(&mut user).await;

    assert_eq!(concurrent_trees.len(), 5);

    // Verify all trees were created with expected naming pattern
    let expected_names = &[
        "ConcurrentTree0",
        "ConcurrentTree1",
        "ConcurrentTree2",
        "ConcurrentTree3",
        "ConcurrentTree4",
    ];
    assert_tree_names_in_collection(&concurrent_trees, expected_names).await;

    // Verify each tree has user data
    for (i, tree) in concurrent_trees.iter().enumerate() {
        let expected_user_data = &[
            ("user_id", &format!("user{i}")),
            ("name", &format!("User {i}")),
            ("email", &format!("user{i}@test.com")),
        ];

        // Convert the expected data to the format needed by assert_tree_data
        let user_data_str: Vec<(&str, &str)> = expected_user_data
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();
        assert_tree_data(tree, "user_data", &user_data_str).await;
    }
}

#[tokio::test]
async fn test_tree_metadata_management() {
    let (_db, mut user) = test_instance_with_user("metadata_user").await;

    // Create tree and update metadata
    let key_id = user
        .get_default_key()
        .expect("AccountSession should have default key");
    let tree = user
        .create_database(Doc::new(), &key_id)
        .await
        .expect("Failed to create tree");

    update_tree_metadata(
        &tree,
        "MetadataTree",
        "2.1.3",
        "A tree for testing metadata",
    )
    .await;

    // Verify metadata was set correctly
    assert_tree_settings(
        &tree,
        &[
            ("name", "MetadataTree"),
            ("version", "2.1.3"),
            ("description", "A tree for testing metadata"),
        ],
    )
    .await;

    assert_tree_name(&tree, "MetadataTree").await;
}

#[tokio::test]
async fn test_tree_management_error_handling() {
    let (_db, user) = test_instance_with_user("error_user").await;

    // Test various error scenarios
    assert_database_error_conditions(&user).await;

    // Test finding non-existent trees with different names
    let test_names = &["", "NonExistent", "Missing", "NotFound"];
    for name in test_names {
        assert_database_not_found(&user, name).await;
    }
}

#[tokio::test]
async fn test_tree_listing_and_searching() {
    let (_db, mut user) = test_instance_with_user("listing_user").await;

    // Create diverse set of trees
    let production_tree = create_database_with_settings(&mut user, "ProductionApp", "3.0").await;
    let staging_tree = create_database_with_settings(&mut user, "StagingApp", "3.0-beta").await;
    let development_tree =
        create_database_with_settings(&mut user, "DevelopmentApp", "3.1-alpha").await;

    let key_id = user
        .get_default_key()
        .expect("AccountSession should have default key");
    let _tree4 = user
        .create_database(Doc::new(), &key_id)
        .await
        .expect("Failed to create unnamed tree");

    // Test finding specific trees
    let production = user
        .find_database("ProductionApp")
        .await
        .expect("Failed to find production");
    assert_database_roots(&production, &[&production_tree]);
    assert_tree_settings(
        &production[0],
        &[("name", "ProductionApp"), ("version", "3.0")],
    )
    .await;

    let staging = user
        .find_database("StagingApp")
        .await
        .expect("Failed to find staging");
    assert_database_roots(&staging, &[&staging_tree]);
    assert_tree_settings(
        &staging[0],
        &[("name", "StagingApp"), ("version", "3.0-beta")],
    )
    .await;

    let development = user
        .find_database("DevelopmentApp")
        .await
        .expect("Failed to find development");
    assert_database_roots(&development, &[&development_tree]);
    assert_tree_settings(
        &development[0],
        &[("name", "DevelopmentApp"), ("version", "3.1-alpha")],
    )
    .await;
}
