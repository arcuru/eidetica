use std::{env, process::Command};

#[test]
fn test_sqlite_inbox_recovers_after_failed_render_without_another_write() {
    let binary = env::var_os("NEXTEST_BIN_EXE_example-inbox")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_example-inbox").into());
    let output = Command::new(binary).output().expect("launch example-inbox");
    assert!(
        output.status.success(),
        "example-inbox exited with {}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 example output");
    assert!(
        stdout.contains("render failed; published=[] checkpoint=S0"),
        "{stdout}"
    );
    assert!(
        stdout.contains("recovered=[B] checkpoint matches fresh read"),
        "{stdout}"
    );
}
