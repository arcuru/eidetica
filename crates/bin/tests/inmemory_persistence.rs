use std::{fs, process::Command};

#[test]
fn cli_init_rejects_malformed_or_unsupported_snapshots_but_accepts_missing_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("eidetica.json");
    let init = || {
        // Nextest archives relocate binaries; fall back to Cargo's path locally.
        Command::new(
            std::env::var_os("NEXTEST_BIN_EXE_eidetica")
                .unwrap_or_else(|| env!("CARGO_BIN_EXE_eidetica").into()),
        )
        .args(["daemon", "--backend", "inmemory", "--data-dir"])
        .arg(dir.path())
        .args(["init", "--username", "admin", "--passwordless"])
        .env_remove("EIDETICA_CACHE_BACKEND")
        .env_remove("EIDETICA_DEVICE_KEY_DIR")
        .output()
        .unwrap()
    };

    for contents in [b"broken json".as_slice(), br#"{"_v":255,"entries":{}}"#] {
        fs::write(&path, contents).unwrap();
        let output = init();
        assert_eq!(fs::read(&path).unwrap(), contents);
        assert!(!output.status.success(), "accepted snapshot {contents:?}");
    }

    fs::remove_file(&path).unwrap();
    let output = init();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
