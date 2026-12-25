use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
}

#[test]
fn test_core_binary_proto_self_test_and_cli_commands() {
    let bin = env!("CARGO_BIN_EXE_gramfuzz-core");
    let root = workspace_root();

    let proto_out = Command::new(bin)
        .arg("--proto-self-test")
        .output()
        .expect("run --proto-self-test");
    assert!(proto_out.status.success());
    let hex_str = String::from_utf8_lossy(&proto_out.stdout)
        .trim()
        .to_string();
    assert!(!hex_str.is_empty() && hex_str.len().is_multiple_of(2));

    let kb_out = Command::new(bin)
        .args(["kb-info", "--kb"])
        .arg(root.join("kb"))
        .output()
        .expect("run kb-info");
    assert!(kb_out.status.success());
    let kb_json = String::from_utf8_lossy(&kb_out.stdout);
    assert!(kb_json.contains("\"advisory_count\":50"));

    let mod_out = Command::new(bin)
        .args(["modules", "--modules"])
        .arg(root.join("modules"))
        .output()
        .expect("run modules");
    assert!(mod_out.status.success());
    let mod_json = String::from_utf8_lossy(&mod_out.stdout);
    assert!(mod_json.contains("\"sast-code-patterns\""));
}

#[test]
fn test_core_binary_stdio_jsonrpc_lifecycle() {
    let bin = env!("CARGO_BIN_EXE_gramfuzz-core");
    let root = workspace_root();

    let mut child = Command::new(bin)
        .arg("--serve-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn --serve-stdio");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    // 1. Handshake
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"engine.handshake","params":{{"protocol_version":"1.0"}}}}"#
    )
    .expect("write handshake");
    stdin.flush().expect("flush");
    let mut line = String::new();
    reader.read_line(&mut line).expect("read handshake");
    assert!(line.contains("\"compatible\":true"));
    assert!(line.contains("\"sast-code-patterns\""));

    // 2. Scan samples with custom rules
    let samples = root.join("samples").to_string_lossy().replace('\\', "/");
    let kb = root.join("kb").to_string_lossy().replace('\\', "/");
    let rules = root
        .join("samples")
        .join("custom-rules")
        .to_string_lossy()
        .replace('\\', "/");
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":2,"method":"engine.scan","params":{{"target_path":"{samples}","kb_path":"{kb}","rules_path":"{rules}"}}}}"#
    )
    .expect("write scan");
    stdin.flush().expect("flush");
    line.clear();
    reader.read_line(&mut line).expect("read scan");
    assert!(line.contains("\"SAST-PY-EVAL\""));
    assert!(line.contains("\"CUST-NO-UNENCRYPTED-ENDPOINT\""));
    assert!(line.contains("\"inline_suppressed\":1"));

    // 3. Unknown method returns JSON-RPC error -32601
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":3,"method":"engine.nonexistent","params":{{}}}}"#
    )
    .expect("write bad method");
    stdin.flush().expect("flush");
    line.clear();
    reader.read_line(&mut line).expect("read error");
    assert!(line.contains("-32601"));

    drop(stdin);
    let status = child.wait().expect("wait");
    assert!(status.success());
}
