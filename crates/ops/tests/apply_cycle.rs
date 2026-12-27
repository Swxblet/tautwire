use std::fs;
use std::path::{Path, PathBuf};

use tautwire_core::ir::DnsRecordType;
use tautwire_core::plan::{ChangeOp, PlanStatus, VerificationResult, VerificationStatus};
use tautwire_ops::backup::{apply_plan, rollback_plan};
use tautwire_ops::error::OpsError;
use tautwire_ops::fs_loader::load_root;
use tautwire_ops::store::{
    discard_pending_plan, list_applied_plans, list_pending_plans, load_applied_plan,
    load_pending_plan, save_pending_plan,
};
use tautwire_ops::{ProposeError, propose_plan};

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

fn clean_lab() -> (tempfile::TempDir, tempfile::TempDir) {
    let root = tempfile::tempdir().expect("root tempdir");
    let state = tempfile::tempdir().expect("state tempdir");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/lab-clean");
    copy_tree(&fixtures, root.path());
    (root, state)
}

fn read(root: &Path, rel: &str) -> String {
    fs::read_to_string(root.join(rel)).expect("read file")
}

fn retag_op(tag: &str) -> ChangeOp {
    ChangeOp::SetServiceImageTag {
        compose_file: PathBuf::from("compose.yaml"),
        service: "backend".to_owned(),
        new_tag: tag.to_owned(),
    }
}

#[test]
fn plan_apply_rollback_cycle_over_lab_clean() {
    let (root, state) = clean_lab();
    let original_compose = read(root.path(), "compose.yaml");
    let original_zone = read(root.path(), "bind/zones/db.lab.local");

    let tree = load_root(root.path()).expect("load");
    let plan = propose_plan(&tree, vec![retag_op("0.9.0")]).expect("plan");
    assert_eq!(plan.status, PlanStatus::Applicable, "{plan:?}");
    assert!(
        plan.proposed_files
            .get(&PathBuf::from("compose.yaml"))
            .expect("compose proposed")
            .contains("lab/backend:0.9.0")
    );
    assert_eq!(plan.source_hashes.len(), 1);
    assert!(!plan.diffs.is_empty());
    assert!(!plan.plan_id.is_empty());
    assert!(plan.created_at.contains('T'));

    save_pending_plan(state.path(), &plan).expect("save pending");
    let listed = list_pending_plans(state.path()).expect("list pending");
    assert_eq!(listed.len(), 1);
    let reloaded = load_pending_plan(state.path(), &plan.plan_id).expect("reload");
    assert_eq!(reloaded, plan);

    apply_plan(root.path(), state.path(), &plan, None).expect("apply");
    let applied_compose = read(root.path(), "compose.yaml");
    assert!(applied_compose.contains("lab/backend:0.9.0"));
    assert!(applied_compose.contains("# tautwire fixture: lab-clean"));
    assert!(!applied_compose.contains("lab/backend:0.3.1"));
    assert_eq!(read(root.path(), "bind/zones/db.lab.local"), original_zone);
    assert!(
        list_pending_plans(state.path())
            .expect("pending")
            .is_empty()
    );
    let applied = list_applied_plans(state.path()).expect("applied");
    assert_eq!(applied.len(), 1);
    let reloaded_applied = load_applied_plan(state.path(), &plan.plan_id).expect("reload applied");
    assert_eq!(reloaded_applied, applied[0]);

    let restored = rollback_plan(root.path(), state.path(), &plan.plan_id).expect("rollback");
    assert_eq!(restored, 1);
    assert_eq!(read(root.path(), "compose.yaml"), original_compose);

    let tree = load_root(root.path()).expect("reload");
    let blocked = propose_plan(
        &tree,
        vec![ChangeOp::RemoveDnsRecord {
            zone: "lab.local.".to_owned(),
            name: "api".to_owned(),
            record_type: DnsRecordType::A,
        }],
    )
    .expect("plan");
    assert_eq!(blocked.status, PlanStatus::Blocked);
    let error = apply_plan(root.path(), state.path(), &blocked, None).unwrap_err();
    assert!(matches!(error, OpsError::PlanBlocked { .. }));

    assert!(!discard_pending_plan(state.path(), "plan-ghost").unwrap());
}

#[test]
fn hash_conflict_aborts_without_writing() {
    let (root, state) = clean_lab();

    let tree = load_root(root.path()).expect("load");
    let plan = propose_plan(&tree, vec![retag_op("0.9.0")]).expect("plan");
    fs::write(
        root.path().join("compose.yaml"),
        "services:\n  backend:\n    image: lab/backend:EXTERNAL\n",
    )
    .expect("external change");

    let error = apply_plan(root.path(), state.path(), &plan, None).unwrap_err();
    assert!(matches!(error, OpsError::HashConflict { .. }));
    assert!(read(root.path(), "compose.yaml").contains("EXTERNAL"));
    assert!(list_applied_plans(state.path()).unwrap().is_empty());
}

#[test]
fn failing_post_verify_rolls_back_everything() {
    let (root, state) = clean_lab();
    let original = read(root.path(), "compose.yaml");

    let tree = load_root(root.path()).expect("load");
    let plan = propose_plan(&tree, vec![retag_op("0.9.0")]).expect("plan");

    let failing_hook = |_root: &Path| {
        vec![VerificationResult {
            tool: "simulated-verifier".to_owned(),
            status: VerificationStatus::Failed {
                output: "boom (test)".to_owned(),
            },
        }]
    };
    let error = apply_plan(root.path(), state.path(), &plan, Some(&failing_hook)).unwrap_err();
    match &error {
        OpsError::PostVerifyFailed { tool } => assert_eq!(tool, "simulated-verifier"),
        other => panic!("expected PostVerifyFailed, got {other:?}"),
    }
    assert_eq!(read(root.path(), "compose.yaml"), original);
}

#[test]
fn invalid_op_never_becomes_a_plan() {
    let (root, _state) = clean_lab();
    let tree = load_root(root.path()).expect("load");
    let error = propose_plan(&tree, vec![retag_op("bad tag")]).unwrap_err();
    assert!(matches!(error, ProposeError::Invalid(_)));
}

#[test]
fn verifier_reports_skipped_and_never_uses_sh() {
    let (root, _state) = clean_lab();
    let tree = load_root(root.path()).expect("load");
    let plan = propose_plan(&tree, vec![retag_op("0.9.0")]).expect("plan");
    assert!(!plan.external_checks.is_empty());

    let tools: Vec<(&str, &VerificationStatus)> = plan
        .external_checks
        .iter()
        .map(|result| (result.tool.as_str(), &result.status))
        .collect();
    let zone = tools
        .iter()
        .find(|(tool, _)| *tool == "named-checkzone")
        .expect("zone check runs");
    assert!(!matches!(zone.1, VerificationStatus::Skipped { .. }));
    let nginx = tools
        .iter()
        .find(|(tool, _)| *tool == "nginx -t")
        .expect("nginx check attempted");
    match nginx.1 {
        // Absent on developer machines: a clean Skip with the reason.
        VerificationStatus::Skipped { reason } => {
            assert!(reason.contains("not installed"), "reason: {reason}")
        }
        // Present on CI runners: executed cleanly either way.
        VerificationStatus::Pass | VerificationStatus::Failed { .. } => {}
    }

    let compose = tools
        .iter()
        .find(|(tool, _)| tool.starts_with("docker compose") || tool.starts_with("podman compose"))
        .expect("compose check attempted");
    assert!(!matches!(compose.1, VerificationStatus::Skipped { .. }));

    let verifier_src = include_str!("../src/verifier.rs");
    assert!(!verifier_src.contains(r#"Command::new("sh""#));
    assert!(!verifier_src.contains(r#"Command::new("bash""#));
    let backup_src = include_str!("../src/backup.rs");
    assert!(!backup_src.contains(r#"Command::new("sh""#));
    assert!(!backup_src.contains(r#"Command::new("bash""#));
}
