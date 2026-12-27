//! The only layer allowed to touch disk and spawn processes. Every
//! subprocess is Command::new with explicit args; shells are forbidden.

pub mod backup;
pub mod error;
pub mod fs_loader;
pub mod store;
pub mod verifier;

use std::path::Path;

use tautwire_core::ir::Diagnostic;
use tautwire_core::plan::{ChangeOp, Plan, PlanError, SimulateRequest, simulate};

use error::OpsError;
use fs_loader::LoadedTree;

#[derive(Debug, thiserror::Error)]
pub enum ProposeError {
    #[error(transparent)]
    Invalid(#[from] PlanError),
    #[error(transparent)]
    Ops(#[from] OpsError),
}

fn new_plan_id() -> String {
    let now = chrono::Utc::now();
    format!("plan-{}", now.format("%Y%m%dT%H%M%S%6fZ"))
}

fn today_yyyymmdd() -> u32 {
    let now = chrono::Utc::now();
    now.format("%Y%m%d").to_string().parse::<u32>().unwrap_or(0)
}

/// # Errors
pub fn propose_plan(tree: &LoadedTree, ops: Vec<ChangeOp>) -> Result<Plan, ProposeError> {
    let now = chrono::Utc::now();
    let loader_diagnostics: Vec<Diagnostic> = tree
        .issues
        .iter()
        .filter_map(|issue| issue.to_diagnostic(&tree.registry))
        .collect();

    let request = SimulateRequest {
        snapshot: &tree.snapshot,
        registry: &tree.registry,
        includes: tree.includes.clone(),
        loader_diagnostics,
        ops,
        plan_id: new_plan_id(),
        created_at: now.to_rfc3339(),
        root_path: tree.root_display.clone(),
        today: today_yyyymmdd(),
    };
    let mut plan = simulate(request)?;

    // herramientas ausentes producen `Skipped` limpio y NO bloquean.
    let root = &tree.root_display;
    let root_path = Path::new(root);
    let staging = verifier::stage_tree(root_path, &tree.snapshot, &plan.proposed_files)?;
    plan.external_checks = verifier::verify_staged(&staging, &tree.snapshot);

    Ok(plan)
}
