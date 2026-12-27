
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tautwire_core::ir::RefFailure;
use tautwire_ops::error::OpsError;
use tautwire_ops::fs_loader::{LoaderIssue, load_root};

fn temp_root(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    for (rel, content) in files {
        let path = dir.path().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(path, content).expect("write");
    }
    dir
}

#[test]
fn invalid_root_is_an_operational_error() {
    let error = load_root(Path::new("/no/such/dir")).unwrap_err();
    match error {
        OpsError::InvalidRoot { .. } => {}
        other => panic!("expected InvalidRoot, got {other:?}"),
    }
}

#[test]
fn files_get_classified_and_hashed() {
    let dir = temp_root(&[("nginx/nginx.conf", "events { }\n"), (".env", "A=1\n")]);
    let tree = load_root(dir.path()).unwrap();
    assert_eq!(tree.snapshot.files.len(), 2);
    let entry = tree
        .snapshot
        .entry(&PathBuf::from("nginx/nginx.conf"))
        .unwrap();
    let digest = Sha256::digest(b"events { }\n");
    let expected: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(entry.sha256, expected);
    assert!(
        tree.registry
            .file_id(&PathBuf::from("nginx/nginx.conf"))
            .is_some()
    );
}

#[test]
fn nginx_include_glob_expands_and_wires_includes() {
    let dir = temp_root(&[
        (
            "nginx/nginx.conf",
            "http { include /etc/nginx/sites-enabled/*.conf; }\n",
        ),
        ("nginx/sites-enabled/a.conf", "server { listen 80; }\n"),
        ("nginx/sites-enabled/b.conf", "server { listen 81; }\n"),
        ("nginx/sites-enabled/ignored.txt", "not a config\n"),
    ]);
    let tree = load_root(dir.path()).unwrap();
    assert!(tree.issues.is_empty(), "issues: {:?}", tree.issues);
    assert_eq!(tree.includes.len(), 2);
    let targets: Vec<PathBuf> = tree
        .includes
        .iter()
        .map(|(_, to)| tree.registry.path(*to).unwrap().to_path_buf())
        .collect();
    assert!(targets.contains(&PathBuf::from("nginx/sites-enabled/a.conf")));
    assert!(targets.contains(&PathBuf::from("nginx/sites-enabled/b.conf")));
}

#[test]
fn missing_include_becomes_cfg_001() {
    let dir = temp_root(&[("nginx/nginx.conf", "include /etc/nginx/missing.conf;\n")]);
    let tree = load_root(dir.path()).unwrap();
    assert_eq!(tree.issues.len(), 1);
    match &tree.issues[0] {
        LoaderIssue::MissingRef { line, pattern, .. } => {
            assert_eq!(*line, 1);
            assert_eq!(pattern, "/etc/nginx/missing.conf");
        }
        other => panic!("expected MissingRef, got {other:?}"),
    }
    let diagnostic = tree.issues[0].to_diagnostic(&tree.registry).unwrap();
    assert_eq!(diagnostic.code.as_str(), "CFG-001");
    match &diagnostic.kind {
        tautwire_core::ir::DiagnosticKind::MissingRef { reason, .. } => {
            assert_eq!(*reason, RefFailure::Missing);
        }
        other => panic!("unexpected kind: {other:?}"),
    }
}

#[test]
fn escaping_reference_is_rejected() {
    let dir = temp_root(&[("nginx/nginx.conf", "include /etc/../../etc/passwd;\n")]);
    let tree = load_root(dir.path()).unwrap();
    assert_eq!(tree.issues.len(), 1);
    match &tree.issues[0] {
        LoaderIssue::EscapedRef { pattern, .. } => {
            assert_eq!(pattern, "/etc/../../etc/passwd");
        }
        other => panic!("expected EscapedRef, got {other:?}"),
    }
}

#[test]
fn include_cycle_is_detected_without_looping() {
    let dir = temp_root(&[
        ("a.conf", "include /etc/b.conf;\n"),
        ("b.conf", "include /etc/a.conf;\n"),
    ]);
    let tree = load_root(dir.path()).unwrap();
    let cycles = tree
        .issues
        .iter()
        .filter(|issue| matches!(issue, LoaderIssue::IncludeCycle { .. }))
        .count();
    assert!(cycles >= 1, "expected a cycle issue, got {:?}", tree.issues);
}

#[test]
fn nested_includes_load_three_levels_deep() {
    let dir = temp_root(&[
        ("nginx/nginx.conf", "include /etc/nginx/first.conf;\n"),
        ("nginx/first.conf", "include /etc/nginx/second.conf;\n"),
        ("nginx/second.conf", "server { listen 80; }\n"),
    ]);
    let tree = load_root(dir.path()).unwrap();
    assert!(tree.issues.is_empty(), "issues: {:?}", tree.issues);
    assert_eq!(tree.includes.len(), 2);
    assert_eq!(tree.registry.len(), 3);
}

#[test]
fn compose_env_file_is_loaded_and_parsed() {
    let dir = temp_root(&[
        (
            "compose.yaml",
            "services:\n  web:\n    image: a:1\n    env_file:\n      - secrets.env\n",
        ),
        ("secrets.env", "TOKEN=abc\n"),
    ]);
    let tree = load_root(dir.path()).unwrap();
    assert!(tree.issues.is_empty(), "issues: {:?}", tree.issues);
    let secrets_id = tree
        .registry
        .file_id(&PathBuf::from("secrets.env"))
        .expect("env_file target registered");
    let _ = tree.registry.content(secrets_id).unwrap();
}

#[test]
fn zone_file_reference_is_wired_from_named_conf() {
    let dir = temp_root(&[
        (
            "bind/named.conf",
            "zone \"lab.local\" { type master; file \"/etc/bind/zones/db.lab.local\"; };\n",
        ),
        (
            "bind/zones/db.lab.local",
            "$ORIGIN lab.local.\napi IN A 10.0.0.1\n",
        ),
    ]);
    let tree = load_root(dir.path()).unwrap();
    assert!(tree.issues.is_empty(), "issues: {:?}", tree.issues);
    assert_eq!(tree.includes.len(), 1);
    let (_, to) = tree.includes[0];
    assert_eq!(
        tree.registry.path(to).unwrap(),
        Path::new("bind/zones/db.lab.local")
    );
}

#[test]
fn symlink_escaping_root_is_ignored() {
    let external = temp_root(&[("outside.conf", "listen 80;\n")]);
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("nginx")).expect("mkdir");
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        external.path().join("outside.conf"),
        dir.path().join("nginx/escaped.conf"),
    )
    .expect("symlink");
    let tree = load_root(dir.path()).unwrap();
    assert!(
        tree.registry
            .file_id(&PathBuf::from("nginx/escaped.conf"))
            .is_none()
    );
    assert!(tree.snapshot.files.is_empty());
}

#[test]
fn symlink_inside_root_is_followed() {
    let dir = temp_root(&[("real/a.conf", "server { listen 80; }\n")]);
    #[cfg(unix)]
    std::os::unix::fs::symlink("real/a.conf", dir.path().join("linked.conf")).expect("symlink");
    let tree = load_root(dir.path()).unwrap();
    assert!(
        tree.registry
            .file_id(&PathBuf::from("linked.conf"))
            .is_some(),
        "in-root symlinks must be followed"
    );
}
