use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_tautwire");

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn fixture_str(name: &str) -> String {
    fixture(name).to_string_lossy().into_owned()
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

fn run(args: &[&str], stdin: Option<&str>) -> Output {
    let mut command = Command::new(BIN);
    command.args(args);
    if stdin.is_some() {
        command.stdin(std::process::Stdio::piped());
    }
    command.stdout(std::process::Stdio::piped());
    command.stderr(std::process::Stdio::piped());
    let mut child = command.spawn().expect("spawn tautwire");
    if let Some(stdin) = stdin {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .expect("stdin piped")
            .write_all(stdin.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait tautwire")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn check_exit_codes_are_consistent() {
    let broken_root = fixture_str("lab-broken");
    let broken = run(&["check", "--root", &broken_root, "--no-color"], None);
    assert_eq!(broken.status.code(), Some(1), "lab-broken must exit 1");

    let clean_root = fixture_str("lab-clean");
    let clean = run(&["check", "--root", &clean_root, "--no-color"], None);
    assert_eq!(clean.status.code(), Some(0), "lab-clean must exit 0");

    let bad_root = run(&["check", "--root", "/no/such/dir"], None);
    assert_eq!(bad_root.status.code(), Some(2), "invalid root must exit 2");
    assert!(stderr(&bad_root).contains("invalid --root"));
}

#[test]
fn version_and_help_are_clean() {
    let version = run(&["--version"], None);
    assert_eq!(version.status.code(), Some(0));
    assert!(stdout(&version).contains("tautwire"));

    let help = run(&["--help"], None);
    assert_eq!(help.status.code(), Some(0));
    let help_text = stdout(&help);
    for subcommand in ["check", "graph", "plan", "apply", "rollback", "tui"] {
        assert!(
            help_text.contains(subcommand),
            "help must mention {subcommand}"
        );
    }

    let plan_help = run(&["plan", "--help"], None);
    assert_eq!(plan_help.status.code(), Some(0));
    let plan_help_text = stdout(&plan_help);
    for subcommand in [
        "image-tag",
        "dns-set",
        "dns-remove",
        "route-set",
        "route-remove",
        "list",
        "show",
        "discard",
    ] {
        assert!(
            plan_help_text.contains(subcommand),
            "plan help must mention {subcommand}"
        );
    }
}

#[test]
fn check_json_is_valid_and_complete() {
    let root = fixture_str("lab-broken");
    let output = run(&["check", "--root", &root, "--format", "json"], None);
    assert_eq!(output.status.code(), Some(1));
    let payload: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("valid JSON");
    let summary = &payload["summary"];
    assert_eq!(summary["errors"], serde_json::json!(4));
    assert_eq!(summary["warnings"], serde_json::json!(2));

    let diagnostics = payload["diagnostics"].as_array().expect("array");
    assert_eq!(diagnostics.len(), 6);
    let codes: Vec<&str> = diagnostics
        .iter()
        .filter_map(|d| d["code"].as_str())
        .collect();
    for expected in ["DNS-001", "NET-001", "NET-002", "TLS-001", "ENV-001"] {
        assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
    }
    for diagnostic in diagnostics {
        assert!(diagnostic["file"].as_str().is_some_and(|f| !f.is_empty()));
        assert!(diagnostic["line"].as_u64().is_some());
        assert!(
            diagnostic["byte_end"].as_u64().unwrap_or(0)
                >= diagnostic["byte_start"].as_u64().unwrap_or(1)
        );
    }
    let dns = diagnostics
        .iter()
        .find(|d| d["code"] == "DNS-001")
        .expect("DNS-001 present");
    assert_eq!(dns["related"].as_array().map(Vec::len), Some(1));
}

#[test]
fn check_sarif_structure_is_valid() {
    let root = fixture_str("lab-broken");
    let output = run(&["check", "--root", &root, "--format", "sarif"], None);
    assert_eq!(output.status.code(), Some(1));
    let payload: serde_json::Value =
        serde_json::from_str(&stdout(&output)).expect("valid SARIF JSON");
    assert_eq!(
        payload["$schema"],
        serde_json::json!("https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json")
    );
    assert_eq!(payload["version"], serde_json::json!("2.1.0"));

    let run = &payload["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], serde_json::json!("tautwire"));

    let results = run["results"].as_array().expect("results array");
    assert_eq!(results.len(), 6);
    let codes: Vec<&str> = results
        .iter()
        .filter_map(|r| r["ruleId"].as_str())
        .collect();
    for expected in ["DNS-001", "NET-001", "NET-002", "TLS-001", "ENV-001"] {
        assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
    }
    let dns = results
        .iter()
        .find(|r| r["ruleId"] == "DNS-001")
        .expect("DNS-001 result");
    assert_eq!(dns["level"], serde_json::json!("error"));
    let location = &dns["locations"][0]["physicalLocation"];
    assert!(location["artifactLocation"]["uri"].as_str().is_some());
    let region = &location["region"];
    assert!(region["startLine"].as_u64().is_some());
    assert!(region["byteOffset"].as_u64().is_some());
    assert!(region["byteLength"].as_u64().is_some());
    assert!(
        dns["message"]["text"]
            .as_str()
            .unwrap_or_default()
            .contains("help:")
    );
    assert_eq!(dns["relatedLocations"].as_array().map(Vec::len), Some(1));

    let rules = run["tool"]["driver"]["rules"].as_array().expect("rules");
    assert_eq!(rules.len(), 5);
    assert!(rules.iter().all(|rule| rule["id"].as_str().is_some()));
}

#[test]
fn sarif_is_rejected_for_plan_commands() {
    let output = run(&["plan", "list", "--format", "sarif"], None);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("sarif applies to the `check`"));
}

#[test]
fn no_color_strips_ansi_escapes() {
    let root = fixture_str("lab-broken");
    let colored = run(&["check", "--root", &root], None);
    assert_eq!(colored.status.code(), Some(1));
    assert!(
        stderr(&colored).contains('\u{1b}'),
        "default output is colored"
    );

    let plain = run(&["check", "--root", &root, "--no-color"], None);
    assert!(
        !stderr(&plain).contains('\u{1b}'),
        "--no-color must strip ANSI escapes"
    );
}

#[test]
fn plan_apply_rollback_cycle_with_state_dir_flag() {
    let workspace = tempfile::tempdir().expect("workspace");
    let root = workspace.path().join("root");
    let state = workspace.path().join("state");
    copy_tree(&fixture("lab-clean"), &root);
    let root_str = root.to_str().unwrap();
    let state_str = state.to_str().unwrap();
    let original = fs::read_to_string(root.join("compose.yaml")).expect("original");

    let create = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "--lang",
            "en",
            "plan",
            "image-tag",
            "--service",
            "backend",
            "--tag",
            "0.9.0",
        ],
        None,
    );
    assert_eq!(create.status.code(), Some(0), "stdout: {}", stdout(&create));
    assert!(stdout(&create).contains("APPLICABLE"));
    assert!(stdout(&create).contains("saved as pending plan"));

    let list = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "--format",
            "json",
            "plan",
            "list",
        ],
        None,
    );
    assert_eq!(list.status.code(), Some(0));
    let payload: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("list JSON");
    let plans = payload["pending_plans"].as_array().expect("plans");
    assert_eq!(plans.len(), 1);
    let plan_id = plans[0]["plan_id"].as_str().expect("plan id").to_owned();
    assert_eq!(plans[0]["status"], serde_json::json!("applicable"));

    let show = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "plan",
            "show",
            &plan_id,
        ],
        None,
    );
    assert_eq!(show.status.code(), Some(0));
    assert!(stdout(&show).contains(&plan_id));
    assert!(stdout(&show).contains("--- a/compose.yaml"));

    let declined = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "--lang",
            "en",
            "apply",
            &plan_id,
        ],
        Some("n\n"),
    );
    assert_eq!(declined.status.code(), Some(1));
    assert!(stdout(&declined).contains("aborted"));
    assert_eq!(
        fs::read_to_string(root.join("compose.yaml")).expect("disk"),
        original
    );

    let apply = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "apply",
            &plan_id,
            "--yes",
        ],
        None,
    );
    assert_eq!(apply.status.code(), Some(0), "stderr: {}", stderr(&apply));
    let applied = fs::read_to_string(root.join("compose.yaml")).expect("disk");
    assert!(applied.contains("lab/backend:0.9.0"));
    assert!(applied.contains("# tautwire fixture: lab-clean"));

    let rollback = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "rollback",
            &plan_id,
        ],
        None,
    );
    assert_eq!(rollback.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(root.join("compose.yaml")).expect("disk"),
        original
    );

    let reapplied = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "apply",
            &plan_id,
            "--yes",
        ],
        None,
    );
    assert_eq!(reapplied.status.code(), Some(2));
}

#[test]
fn blocked_plan_creates_with_exit_one() {
    let workspace = tempfile::tempdir().expect("workspace");
    let root = workspace.path().join("root");
    let state = workspace.path().join("state");
    copy_tree(&fixture("lab-clean"), &root);
    let root_str = root.to_str().unwrap();
    let state_str = state.to_str().unwrap();

    let output = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "plan",
            "dns-remove",
            "--zone",
            "lab.local.",
            "--name",
            "api",
            "--type",
            "A",
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(1), "stdout: {}", stdout(&output));
    assert!(stdout(&output).contains("BLOCKED"));
    assert!(stdout(&output).contains("new Error"));
    let list = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "--format",
            "json",
            "plan",
            "list",
        ],
        None,
    );
    let payload: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("list JSON");
    assert_eq!(
        payload["pending_plans"][0]["status"],
        serde_json::json!("blocked")
    );
}

#[test]
fn invalid_operation_is_an_operational_error() {
    let root = fixture_str("lab-clean");
    let state = tempfile::tempdir().expect("state");
    let output = run(
        &[
            "--root",
            &root,
            "--state-dir",
            state.path().to_str().unwrap(),
            "plan",
            "image-tag",
            "--service",
            "backend",
            "--tag",
            "bad tag",
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("invalid"));

    let output = run(
        &[
            "--root",
            &root,
            "--state-dir",
            state.path().to_str().unwrap(),
            "plan",
            "image-tag",
            "--service",
            "backend",
            "--tag",
            "1.0",
            "--compose",
            "../../etc/passwd",
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn hash_conflict_exits_two_without_writing() {
    let workspace = tempfile::tempdir().expect("workspace");
    let root = workspace.path().join("root");
    let state = workspace.path().join("state");
    copy_tree(&fixture("lab-clean"), &root);
    let root_str = root.to_str().unwrap();
    let state_str = state.to_str().unwrap();

    let create = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "plan",
            "image-tag",
            "--service",
            "backend",
            "--tag",
            "0.9.0",
        ],
        None,
    );
    assert_eq!(create.status.code(), Some(0));
    let plan_id = {
        let list = run(
            &[
                "--root",
                root_str,
                "--state-dir",
                state_str,
                "--format",
                "json",
                "plan",
                "list",
            ],
            None,
        );
        let payload: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("list JSON");
        payload["pending_plans"][0]["plan_id"]
            .as_str()
            .expect("id")
            .to_owned()
    };

    fs::write(root.join("compose.yaml"), "services: {}\n").expect("external write");

    let apply = run(
        &[
            "--root",
            root_str,
            "--state-dir",
            state_str,
            "apply",
            &plan_id,
            "--yes",
        ],
        None,
    );
    assert_eq!(apply.status.code(), Some(2));
    assert!(stderr(&apply).contains("SHA-256 conflict"));
    assert_eq!(
        fs::read_to_string(root.join("compose.yaml")).expect("disk"),
        "services: {}\n"
    );
}

#[test]
fn graph_emits_dot_and_json() {
    let root = fixture_str("lab-broken");
    let dot = run(&["graph", "--root", &root, "--emit", "dot"], None);
    assert_eq!(dot.status.code(), Some(0));
    assert!(stdout(&dot).starts_with("digraph tautwire {"));

    let json = run(&["graph", "--root", &root, "--emit", "json"], None);
    assert_eq!(json.status.code(), Some(0));
    let payload: serde_json::Value = serde_json::from_str(&stdout(&json)).expect("graph JSON");
    assert!(payload["nodes"].as_array().is_some_and(|n| !n.is_empty()));
}

#[test]
fn lang_es_translates_diagnostics_and_summary() {
    let root = fixture_str("lab-broken");
    let output = run(
        &["check", "--root", &root, "--lang", "es", "--format", "json"],
        None,
    );
    assert_eq!(output.status.code(), Some(1));
    let payload: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("JSON");
    let diagnostics = payload["diagnostics"].as_array().expect("array");
    let env = diagnostics
        .iter()
        .find(|d| d["code"] == "ENV-001")
        .expect("ENV-001 present");
    let message = env["message"].as_str().unwrap_or_default();
    assert!(message.contains("referencia la variable"), "got: {message}");
    assert!(
        env["help"]
            .as_str()
            .unwrap_or_default()
            .contains("dale un default"),
        "help must be Spanish"
    );

    let text = run(
        &["check", "--root", &root, "--lang", "es", "--no-color"],
        None,
    );
    assert!(stdout(&text).contains("ficheros comprobados"));
}

#[test]
fn check_verify_reports_tools_and_keeps_exit_code() {
    let root = fixture_str("lab-clean");
    let output = run(&["check", "--root", &root, "--verify", "--no-color"], None);
    assert_eq!(output.status.code(), Some(0), "stdout: {}", stdout(&output));
    let text = stdout(&output);
    // Tool availability depends on the environment (CI runners ship
    // nginx; developer machines may not): assert the section lists the
    // tools and that nothing failed on the clean fixture.
    assert!(text.contains("named-checkzone"));
    assert!(text.contains("nginx -t"));
    assert!(!text.contains("FAILED"));
}
