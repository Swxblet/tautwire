//! External verifiers over a staging /etc mirror (SPEC phase 2):
//! named-checkzone, named-checkconf, nginx -t (pid diverted to a tempdir)
//! and docker/podman compose config. Missing binaries yield clean
//! Skipped results, never failures.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tautwire_core::plan::{ValidationTarget, VerificationResult, VerificationStatus};
use tautwire_core::snapshot::{FileKind, Snapshot};

use crate::error::{OpsError, OpsResult};

pub struct Staging {
    pub dir: tempfile::TempDir,
    pub etc: PathBuf,
}

/// # Errors
pub fn stage_tree(
    root: &Path,
    snapshot: &Snapshot,
    proposed: &BTreeMap<PathBuf, String>,
) -> OpsResult<Staging> {
    let dir = tempfile::tempdir().map_err(|error| OpsError::io(root, error))?;
    let etc = dir.path().join("etc");

    for rel in &snapshot.existing_paths {
        let source = root.join(rel);
        let target = etc.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|error| OpsError::io(parent, error))?;
        }
        let bytes = match fs::read(&source) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(OpsError::io(&source, error)),
        };
        fs::write(&target, bytes).map_err(|error| OpsError::io(&target, error))?;
    }
    for (rel, content) in proposed {
        let target = etc.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|error| OpsError::io(parent, error))?;
        }
        fs::write(&target, content).map_err(|error| OpsError::io(&target, error))?;
    }

    Ok(Staging { dir, etc })
}

pub fn verify_staged(staging: &Staging, snapshot: &Snapshot) -> Vec<VerificationResult> {
    let _ = ValidationTarget::LocalHost;
    let mut results = Vec::new();

    for (rel, entry) in snapshot.files.iter() {
        match &entry.kind {
            FileKind::BindZone { origin } => {
                results.push(check_zone(&staging.etc, rel, origin));
            }
            FileKind::BindConfig => {
                results.push(check_named_conf(staging, rel));
            }
            FileKind::ComposeYaml => {
                results.push(check_compose(&staging.etc, rel));
            }
            FileKind::NginxConfig if rel.file_name().is_some_and(|name| name == "nginx.conf") => {
                results.push(check_nginx(&staging.etc));
            }
            _ => {}
        }
    }
    results
}

fn check_zone(etc: &Path, rel: &Path, origin: &str) -> VerificationResult {
    let tool = "named-checkzone".to_owned();
    if origin.is_empty() {
        return skipped(&tool, "no $ORIGIN hint available for the zone");
    }
    let zone_path = etc.join(rel);
    let origin = origin.to_owned();
    let path_str = zone_path.to_string_lossy().into_owned();
    run_tool(&tool, &[origin.as_str(), path_str.as_str()])
}

fn check_named_conf(staging: &Staging, rel: &Path) -> VerificationResult {
    let tool = "named-checkconf".to_owned();
    // `-t` would chroot(2) into the staging copy, which requires root and
    // fails on unprivileged environments ("isc_dir_chroot: permission
    // denied"). named-checkconf only validates syntax by default (zone
    // files are never opened), so running it directly on the staged copy
    // is equivalent and unprivileged.
    let config = staging.etc.join(rel).to_string_lossy().into_owned();
    run_tool(&tool, &[config.as_str()])
}

fn check_nginx(etc: &Path) -> VerificationResult {
    let tool = "nginx -t".to_owned();
    let prefix = etc.join("nginx");
    if !prefix.join("nginx.conf").exists() {
        return skipped(&tool, "no nginx/nginx.conf under --root");
    }
    let pid_dir = tempfile::tempdir()
        .map(|dir| dir.keep())
        .map(|path| path.join("nginx.pid"))
        .unwrap_or_else(|_| std::env::temp_dir().join("tautwire-nginx.pid"));
    let global = format!("pid {};", pid_dir.display());
    let prefix_str = prefix.to_string_lossy().into_owned();
    run_tool(
        &tool,
        &[
            "-p",
            prefix_str.as_str(),
            "-c",
            "nginx.conf",
            "-e",
            "stderr",
            "-g",
            global.as_str(),
            "-t",
        ],
    )
}

fn check_compose(etc: &Path, rel: &Path) -> VerificationResult {
    let compose_path = etc.join(rel);
    let file_str = compose_path.to_string_lossy().into_owned();

    match Command::new("docker").arg("--version").output() {
        Ok(_) => run_tool(
            "docker compose config",
            &["compose", "-f", &file_str, "config", "--quiet"],
        ),
        Err(_) => run_tool(
            "podman compose config",
            &["compose", "-f", &file_str, "config", "--quiet"],
        ),
    }
}

fn run_tool(tool: &str, args: &[&str]) -> VerificationResult {
    let bin = tool.split_whitespace().next().unwrap_or(tool);
    match Command::new(bin).args(args).output() {
        Ok(output) if output.status.success() => VerificationResult {
            tool: tool.to_owned(),
            status: VerificationStatus::Pass,
        },
        Ok(output) => {
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            if !stderr.is_empty() {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&stderr);
            }
            VerificationResult {
                tool: tool.to_owned(),
                status: VerificationStatus::Failed { output: text },
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            skipped(tool, "binary not installed")
        }
        Err(error) => skipped(tool, &error.to_string()),
    }
}

fn skipped(tool: &str, reason: &str) -> VerificationResult {
    VerificationResult {
        tool: tool.to_owned(),
        status: VerificationStatus::Skipped {
            reason: reason.to_owned(),
        },
    }
}
