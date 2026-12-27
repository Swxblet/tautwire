//! Plan persistence as JSON under <state_dir>/pending_plans/ and the
//! applied registry under <state_dir>/applied_plans/.

use std::fs;
use std::path::{Path, PathBuf};

use tautwire_core::plan::Plan;

use crate::backup::atomic_write;
use crate::error::{OpsError, OpsResult};

pub fn default_state_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(xdg).join("tautwire");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".local/state/tautwire")
}

pub fn pending_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("pending_plans")
}

pub fn applied_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("applied_plans")
}

pub fn plan_to_json(plan: &Plan) -> OpsResult<String> {
    serde_json::to_string_pretty(plan).map_err(|error| OpsError::Serialize(error.to_string()))
}

pub fn plan_from_json(raw: &str) -> OpsResult<Plan> {
    serde_json::from_str(raw).map_err(|error| OpsError::Serialize(error.to_string()))
}

pub fn save_pending_plan(state_dir: &Path, plan: &Plan) -> OpsResult<PathBuf> {
    let dir = pending_dir(state_dir);
    fs::create_dir_all(&dir).map_err(|error| OpsError::io(&dir, error))?;
    let path = dir.join(format!("{}.json", plan.plan_id));
    atomic_write(&path, &plan_to_json(plan)?)?;
    Ok(path)
}

pub fn list_pending_plans(state_dir: &Path) -> OpsResult<Vec<Plan>> {
    list_plans(&pending_dir(state_dir))
}

pub fn load_pending_plan(state_dir: &Path, plan_id: &str) -> OpsResult<Plan> {
    load_plan(&pending_dir(state_dir), plan_id)
}

pub fn discard_pending_plan(state_dir: &Path, plan_id: &str) -> OpsResult<bool> {
    let path = pending_dir(state_dir).join(format!("{plan_id}.json"));
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(OpsError::io(path, error)),
    }
}

pub fn save_applied_plan(state_dir: &Path, plan: &Plan) -> OpsResult<()> {
    let dir = applied_dir(state_dir);
    fs::create_dir_all(&dir).map_err(|error| OpsError::io(&dir, error))?;
    let path = dir.join(format!("{}.json", plan.plan_id));
    atomic_write(&path, &plan_to_json(plan)?)?;
    let _ = discard_pending_plan(state_dir, &plan.plan_id);
    Ok(())
}

pub fn load_applied_plan(state_dir: &Path, plan_id: &str) -> OpsResult<Plan> {
    load_plan(&applied_dir(state_dir), plan_id)
}

pub fn list_applied_plans(state_dir: &Path) -> OpsResult<Vec<Plan>> {
    list_plans(&applied_dir(state_dir))
}

fn list_plans(dir: &Path) -> OpsResult<Vec<Plan>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(OpsError::io(dir, error)),
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();
    let mut plans = Vec::with_capacity(paths.len());
    for path in paths {
        let raw = fs::read_to_string(&path).map_err(|error| OpsError::io(&path, error))?;
        plans.push(plan_from_json(&raw)?);
    }
    Ok(plans)
}

fn load_plan(dir: &Path, plan_id: &str) -> OpsResult<Plan> {
    let path = dir.join(format!("{plan_id}.json"));
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(OpsError::PlanNotFound {
                plan_id: plan_id.to_owned(),
            });
        }
        Err(error) => return Err(OpsError::io(path, error)),
    };
    plan_from_json(&raw)
}
