//! MCP integration tests (phase 5 gate): real binary over stdio.
//! Verifies the handshake, the closed read-only tool surface, real
//! diagnostics, propose_changes storing a plan while `--root` stays
//! byte-for-byte intact, and the clean rejection of invalid ChangeOps.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_tautwire");

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read src") {
        let entry = entry.expect("entry");
        let target = dst.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy");
        }
    }
}

/// Sends the frames and returns (stdout, stderr).
fn mcp_session(root: &Path, state: &Path, frames: &[Value]) -> (String, String) {
    let mut child = Command::new(BIN)
        .arg("mcp")
        .arg("--root")
        .arg(root)
        .arg("--state-dir")
        .arg(state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tautwire mcp");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        for frame in frames {
            writeln!(stdin, "{frame}").expect("write frame");
        }
    }
    let output: Output = child.wait_with_output().expect("wait mcp");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn request(id: u64, method: &str, params: Value) -> Value {
    json_rpc("2.0", Some(id), method, Some(params))
}

fn json_rpc(jsonrpc: &str, id: Option<u64>, method: &str, params: Option<Value>) -> Value {
    let mut frame = serde_json::json!({ "jsonrpc": jsonrpc, "method": method });
    if let Some(id) = id {
        frame["id"] = serde_json::json!(id);
    }
    if let Some(params) = params {
        frame["params"] = params;
    }
    frame
}

fn parse_lines(stdout: &str) -> Vec<Value> {
    stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("valid JSON-RPC frame"))
        .collect()
}

#[test]
fn handshake_tools_list_and_diagnostics() {
    let root = fixture("lab-broken");
    let state = tempfile::tempdir().expect("state");

    let frames = vec![
        request(
            1,
            "initialize",
            serde_json::json!({ "protocolVersion": "2024-11-05" }),
        ),
        json_rpc("2.0", None, "notifications/initialized", None),
        request(2, "tools/list", serde_json::json!({})),
        request(
            3,
            "tools/call",
            serde_json::json!({
                "name": "get_diagnostics",
                "arguments": {},
            }),
        ),
    ];
    let (stdout, stderr) = mcp_session(&root, state.path(), &frames);
    let responses = parse_lines(&stdout);

    // initialize -> id 1 with protocol info.
    let init = responses
        .iter()
        .find(|r| r["id"] == 1)
        .expect("initialize response");
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "tautwire");
    // notifications/initialized produces NO frame.
    assert_eq!(
        responses.iter().filter(|r| r.get("id").is_none()).count(),
        0
    );

    // tools/list: closed surface, no destructive tools ever.
    let tools = responses
        .iter()
        .find(|r| r["id"] == 2)
        .expect("tools/list response");
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "inspect_topology",
            "get_diagnostics",
            "list_services",
            "read_config_summary",
            "list_pending_plans",
            "show_plan",
            "propose_changes",
        ]
    );
    for forbidden in ["apply", "rollback", "write_file", "exec", "shell", "delete"] {
        assert!(!names.contains(&forbidden), "forbidden tool {forbidden}");
    }

    // get_diagnostics over lab-broken: the five seeded codes.
    let diagnostics = responses
        .iter()
        .find(|r| r["id"] == 3)
        .expect("tools/call response");
    assert_eq!(diagnostics["result"]["isError"], Value::Null);
    let payload: Value = {
        let text = diagnostics["result"]["content"][0]["text"]
            .as_str()
            .expect("text content");
        serde_json::from_str(text).expect("tool result JSON")
    };
    assert_eq!(payload["summary"]["errors"], 4);
    assert_eq!(payload["summary"]["warnings"], 2);
    let codes: Vec<&str> = payload["diagnostics"]
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|d| d["code"].as_str())
        .collect();
    for expected in ["DNS-001", "NET-001", "NET-002", "TLS-001", "ENV-001"] {
        assert!(codes.contains(&expected), "missing {expected}");
    }

    // Frames only on stdout; anything else goes to stderr.
    assert!(stdout.lines().all(|line| line.starts_with('{')));
    let _ = stderr;
}

#[test]
fn propose_changes_stores_a_plan_without_touching_root() {
    let workspace = tempfile::tempdir().expect("workspace");
    let root = workspace.path().join("root");
    copy_tree(&fixture("lab-clean"), &root);
    let state = tempfile::tempdir().expect("state");
    let before: Vec<(PathBuf, Vec<u8>)> = walk_files(&root);

    let propose_frame = request(
        4,
        "tools/call",
        serde_json::json!({
            "name": "propose_changes",
            "arguments": {
                "ops": [
                    {
                        "type": "set_service_image_tag",
                        "compose_file": "compose.yaml",
                        "service": "backend",
                        "new_tag": "0.9.0",
                    },
                ],
            },
        }),
    );
    let (stdout, _stderr) = mcp_session(&root, state.path(), &[propose_frame]);
    let responses = parse_lines(&stdout);
    let call = responses
        .iter()
        .find(|r| r["id"] == 4)
        .expect("propose response");
    assert_eq!(call["result"]["isError"], Value::Null);

    let payload: Value = {
        let text = call["result"]["content"][0]["text"].as_str().expect("text");
        serde_json::from_str(text).expect("plan JSON")
    };
    let plan_id = payload["plan_id"].as_str().expect("plan id").to_owned();
    assert!(plan_id.starts_with("plan-"));
    assert_eq!(payload["status"], "applicable");
    let diff = payload["diff"][0].as_str().unwrap_or_default();
    assert!(diff.contains("+    image: lab/backend:0.9.0"));

    // The plan exists in pending_plans/…
    let stored = state
        .path()
        .join("pending_plans")
        .join(format!("{plan_id}.json"));
    let stored_plan: Value =
        serde_json::from_str(&fs::read_to_string(&stored).expect("stored plan"))
            .expect("valid plan JSON");
    assert_eq!(stored_plan["plan_id"], plan_id.as_str());

    // …and --root is byte-for-byte intact.
    let after = walk_files(&root);
    assert_eq!(before, after, "--root must remain untouched");
}

#[test]
fn propose_changes_rejects_invalid_ops_cleanly() {
    let workspace = tempfile::tempdir().expect("workspace");
    let root = workspace.path().join("root");
    copy_tree(&fixture("lab-clean"), &root);
    let state = tempfile::tempdir().expect("state");

    // Traversal in compose_file: rejected by strict validation.
    let traversal = request(
        5,
        "tools/call",
        serde_json::json!({
            "name": "propose_changes",
            "arguments": {
                "ops": [
                    {
                        "type": "set_service_image_tag",
                        "compose_file": "../../etc/passwd",
                        "service": "backend",
                        "new_tag": "0.9.0",
                    },
                ],
            },
        }),
    );
    // Injection attempt: newline inside the tag.
    let injection = request(
        6,
        "tools/call",
        serde_json::json!({
            "name": "propose_changes",
            "arguments": {
                "ops": [
                    {
                        "type": "set_service_image_tag",
                        "compose_file": "compose.yaml",
                        "service": "backend",
                        "new_tag": "0.9\n; rm -rf /",
                    },
                ],
            },
        }),
    );
    let (stdout, _stderr) = mcp_session(&root, state.path(), &[traversal, injection]);
    let responses = parse_lines(&stdout);

    for id in [5, 6] {
        let call = responses
            .iter()
            .find(|r| r["id"] == serde_json::json!(id))
            .unwrap_or_else(|| panic!("response {id} missing"));
        assert_eq!(
            call["result"]["isError"], true,
            "id {id} must be a tool error"
        );
        let text = call["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(text.contains("invalid"), "error text: {text}");
    }
    // Nothing was stored.
    let pending = state.path().join("pending_plans");
    assert!(
        fs::read_dir(&pending)
            .map(|mut d| d.next().is_none())
            .unwrap_or(true)
    );
}

#[test]
fn unknown_method_and_unknown_tool_answer_protocol_errors() {
    let root = fixture("lab-clean");
    let state = tempfile::tempdir().expect("state");
    let frames = vec![
        request(7, "no/such/method", serde_json::json!({})),
        request(
            8,
            "tools/call",
            serde_json::json!({ "name": "exec", "arguments": {} }),
        ),
    ];
    let (stdout, _stderr) = mcp_session(&root, state.path(), &frames);
    let responses = parse_lines(&stdout);

    let unknown = responses
        .iter()
        .find(|r| r["id"] == 7)
        .expect("method error response");
    assert_eq!(unknown["error"]["code"], -32601);

    let exec = responses
        .iter()
        .find(|r| r["id"] == 8)
        .expect("unknown tool response");
    assert_eq!(exec["result"]["isError"], true);
    let text = exec["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(text.contains("unknown tool"));
}

/// Byte snapshot of every file under a root.
fn walk_files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    collect(root, root, &mut out);
    out.sort();
    out
}

fn collect(base: &Path, dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if entry.file_type().expect("type").is_dir() {
            collect(base, &path, out);
        } else {
            let rel = path.strip_prefix(base).expect("rel").to_path_buf();
            out.push((rel, fs::read(&path).expect("read file")));
        }
    }
}
