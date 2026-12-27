//! Backups, atomic writes, apply and rollback (SPEC phase 2):
//! backups live under <state_dir>/backups/<plan_id>/ (never in /etc),
//! writes go temp -> sync_all -> rename, SHA-256 hashes are verified
//! before touching anything, and a failing post-write hook triggers
//! an immediate automatic rollback.

use std::fs;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tautwire_core::plan::{Plan, VerificationResult, VerificationStatus};

use crate::error::{OpsError, OpsResult};
use crate::fs_loader::to_hex;
use crate::store;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupEntry {
    pub rel_path: PathBuf,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub plan_id: String,
    pub created_at: String,
    pub root_display: PathBuf,
    pub files: Vec<BackupEntry>,
}

pub fn backup_dir(state_dir: &Path, plan_id: &str) -> PathBuf {
    state_dir.join("backups").join(plan_id)
}

/// `rename()`.
pub fn atomic_write(abs_path: &Path, contents: &str) -> OpsResult<()> {
    atomic_write_bytes(abs_path, contents.as_bytes())
}

pub fn atomic_write_bytes(abs_path: &Path, contents: &[u8]) -> OpsResult<()> {
    let parent = abs_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| OpsError::io(parent, error))?;
    let temp = parent.join(format!(
        ".{}.tautwire-tmp-{}",
        abs_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        std::process::id()
    ));
    {
        let mut file = File::create(&temp).map_err(|error| OpsError::io(&temp, error))?;
        file.write_all(contents)
            .map_err(|error| OpsError::io(&temp, error))?;
        file.sync_all()
            .map_err(|error| OpsError::io(&temp, error))?;
    }
    fs::rename(&temp, abs_path).map_err(|error| {
        let _ = fs::remove_file(&temp);
        OpsError::io(abs_path, error)
    })?;
    Ok(())
}

pub fn sha256_of_file(abs_path: &Path) -> OpsResult<String> {
    let bytes = fs::read(abs_path).map_err(|error| OpsError::io(abs_path, error))?;
    Ok(to_hex(&Sha256::digest(&bytes)))
}

pub fn create_backup(
    state_dir: &Path,
    root: &Path,
    plan_id: &str,
    rel_paths: &[PathBuf],
) -> OpsResult<BackupManifest> {
    let dir = backup_dir(state_dir, plan_id);
    fs::create_dir_all(&dir).map_err(|error| OpsError::io(&dir, error))?;

    let mut entries = Vec::with_capacity(rel_paths.len());
    for rel in rel_paths {
        let source = root.join(rel);
        let bytes = match fs::read(&source) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(OpsError::io(&source, error)),
        };
        let target = dir.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|error| OpsError::io(parent, error))?;
        }
        fs::write(&target, &bytes).map_err(|error| OpsError::io(&target, error))?;
        let copied = fs::read(&target).map_err(|error| OpsError::io(&target, error))?;
        if copied != bytes {
            return Err(OpsError::BackupMissing {
                plan_id: plan_id.to_owned(),
            });
        }
        entries.push(BackupEntry {
            rel_path: rel.clone(),
            sha256: to_hex(&Sha256::digest(&bytes)),
            size: bytes.len() as u64,
        });
    }

    let manifest = BackupManifest {
        plan_id: plan_id.to_owned(),
        created_at: chrono::Utc::now().to_rfc3339(),
        root_display: root.to_path_buf(),
        files: entries,
    };
    let manifest_path = dir.join("manifest.json");
    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|error| OpsError::Serialize(error.to_string()))?;
    atomic_write(&manifest_path, &json)?;
    Ok(manifest)
}

pub fn load_backup_manifest(state_dir: &Path, plan_id: &str) -> OpsResult<BackupManifest> {
    let path = backup_dir(state_dir, plan_id).join("manifest.json");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(OpsError::BackupMissing {
                plan_id: plan_id.to_owned(),
            });
        }
        Err(error) => return Err(OpsError::io(path, error)),
    };
    serde_json::from_str(&raw).map_err(|error| OpsError::Serialize(error.to_string()))
}

pub fn restore_backup(state_dir: &Path, root: &Path, plan_id: &str) -> OpsResult<usize> {
    let manifest = load_backup_manifest(state_dir, plan_id)?;
    let dir = backup_dir(state_dir, plan_id);
    let mut restored = 0usize;
    for entry in &manifest.files {
        let backup_path = dir.join(&entry.rel_path);
        let bytes = match fs::read(&backup_path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(OpsError::BackupMissing {
                    plan_id: plan_id.to_owned(),
                });
            }
            Err(error) => return Err(OpsError::io(backup_path, error)),
        };
        if to_hex(&Sha256::digest(&bytes)) != entry.sha256 {
            return Err(OpsError::BackupMissing {
                plan_id: plan_id.to_owned(),
            });
        }
        let target = root.join(&entry.rel_path);
        atomic_write_bytes(&target, &bytes)?;
        restored += 1;
    }
    Ok(restored)
}

pub type PostVerifyHook<'a> = &'a dyn Fn(&Path) -> Vec<VerificationResult>;

pub fn apply_plan(
    root: &Path,
    state_dir: &Path,
    plan: &Plan,
    post_verify: Option<PostVerifyHook<'_>>,
) -> OpsResult<()> {
    if !plan.is_applicable() {
        return Err(OpsError::PlanBlocked {
            plan_id: plan.plan_id.clone(),
            reason: plan
                .blocked_reason
                .clone()
                .unwrap_or_else(|| "unknown reason".to_owned()),
        });
    }

    for (rel, expected) in &plan.source_hashes {
        let current = sha256_of_file(&root.join(rel))?;
        if current != *expected {
            return Err(OpsError::HashConflict {
                rel_path: rel.clone(),
            });
        }
    }

    let affected: Vec<PathBuf> = plan.proposed_files.keys().cloned().collect();
    create_backup(state_dir, root, &plan.plan_id, &affected)?;

    for (rel, content) in &plan.proposed_files {
        atomic_write(&root.join(rel), content)?;
    }

    if let Some(hook) = post_verify {
        let results = hook(root);
        if let Some(failure) = results
            .iter()
            .find(|result| matches!(result.status, VerificationStatus::Failed { .. }))
        {
            restore_backup(state_dir, root, &plan.plan_id)?;
            return Err(OpsError::PostVerifyFailed {
                tool: failure.tool.clone(),
            });
        }
    }

    store::save_applied_plan(state_dir, plan)?;
    Ok(())
}

pub fn rollback_plan(root: &Path, state_dir: &Path, plan_id: &str) -> OpsResult<usize> {
    restore_backup(state_dir, root, plan_id)
}
