use std::{env, process::Command};

#[test]
fn test_sqlite_bookmark_reopens_after_restart() {
    let binary = env::var_os("NEXTEST_BIN_EXE_example-at")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_example-at").into());
    let output = Command::new(binary).output().expect("launch example-at");
    assert!(
        output.status.success(),
        "example-at exited with {}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 example output");
    assert!(
        stdout.contains("saved=draft receipt=absent | now=sent receipt=present"),
        "{stdout}"
    );
    assert!(
        stdout.contains("history unavailable (EntryNotFound), not a missing key (KeyNotFound)"),
        "{stdout}"
    );
}
