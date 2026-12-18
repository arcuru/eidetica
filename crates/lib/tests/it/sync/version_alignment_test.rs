use eidetica::{
    Entry,
    sync::{
        protocol::SyncRequest,
        transports::{SyncTransport, http::HttpTransport, iroh::IrohTransport},
    },
};
use iroh::RelayMode;

/// Test to demonstrate that HTTP and Iroh transports use aligned v0 versioning
#[tokio::test]
async fn test_version_alignment() {
    // Both transports should be using v0 versioning
    let http_transport = HttpTransport::builder()
        .bind("127.0.0.1:0")
        .build_sync()
        .unwrap();
    let iroh_transport = IrohTransport::builder()
        .relay_mode(RelayMode::Disabled)
        .build()
        .unwrap();

    // Start both servers
    let (_instance1, handler1) = super::helpers::setup_test_handler().await;
    let (_instance2, handler2) = super::helpers::setup_test_handler().await;
    http_transport.start_server(handler1).await.unwrap();
    iroh_transport.start_server(handler2).await.unwrap();

    // Get server addresses
    let http_addr = http_transport.get_server_address().unwrap();
    let iroh_addr = iroh_transport.get_server_address().unwrap();

    // HTTP should be using v0 endpoint
    assert!(http_addr.starts_with("127.0.0.1:"));

    // Iroh address should be base64url-encoded
    assert!(
        !iroh_addr.starts_with('{'),
        "Iroh address should be base64url-encoded, not raw JSON: {iroh_addr}"
    );

    // Both should be ready for v0 API calls
    // (The actual API calls are tested in other test files)

    // Clean up
    http_transport.stop_server().await.unwrap();
    iroh_transport.stop_server().await.unwrap();
}

/// Test HTTP v0 endpoint format explicitly
#[tokio::test]
async fn test_http_v0_endpoint_format() {
    let transport = HttpTransport::builder()
        .bind("127.0.0.1:0")
        .build_sync()
        .unwrap();
    let (instance, handler) = super::helpers::setup_test_handler().await;
    transport.start_server(handler).await.unwrap();
    let endpoint = format!("http://{}/api/v0", transport.get_server_address().unwrap());

    let client = reqwest::Client::new();
    let entry = Entry::root_builder()
        .set_subtree_data("data", r#"{"test": "v0_endpoint"}"#)
        .build()
        .expect("Entry should build successfully");
    let id = entry.id();
    assert!(!instance.has_entry(&id).await);

    // v3 could push directly, without first asking the receiver's version.
    let legacy = client
        .post(&endpoint)
        .json(&serde_json::json!({"SendEntries": [&entry]}))
        .send()
        .await
        .unwrap();
    assert!(
        !instance.has_entry(&id).await,
        "legacy push reached storage"
    );
    assert_eq!(legacy.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);

    let request = SyncRequest::SendEntries(vec![entry.clone()]);
    assert_eq!(
        serde_json::to_value(&request).unwrap(),
        serde_json::json!({"SendEntriesV4": [entry]}),
    );
    let response = client.post(endpoint).json(&request).send().await.unwrap();

    assert!(response.status().is_success());

    let json: serde_json::Value = response.json().await.unwrap();
    assert_eq!(json, "Ack");
    assert!(
        instance.has_entry(&id).await,
        "v4 push did not reach storage"
    );

    transport.stop_server().await.unwrap();
}
