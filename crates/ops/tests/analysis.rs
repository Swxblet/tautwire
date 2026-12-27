
use std::path::{Path, PathBuf};

use tautwire_core::analyze;
use tautwire_core::ir::{Severity, SeverityCounts};
use tautwire_ops::fs_loader::load_root;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn analyze_fixture(name: &str) -> SeverityCounts {
    let tree = load_root(&fixture(name)).expect("fixture loads");
    let loader_diagnostics = tree
        .issues
        .iter()
        .filter_map(|issue| issue.to_diagnostic(&tree.registry))
        .collect::<Vec<_>>();
    let analysis = analyze(
        &tree.snapshot,
        &tree.registry,
        tree.includes.clone(),
        loader_diagnostics,
    );
    for diagnostic in &analysis.diagnostics {
        assert!(
            tree.registry
                .content(diagnostic.primary_span.file_id)
                .is_ok(),
            "primary span must point at a registered file"
        );
        assert!(
            diagnostic.primary_span.byte_end >= diagnostic.primary_span.byte_start,
            "spans must be well formed"
        );
    }
    analysis.counts
}

fn codes_of(name: &str) -> Vec<String> {
    let tree = load_root(&fixture(name)).expect("fixture loads");
    let loader_diagnostics = tree
        .issues
        .iter()
        .filter_map(|issue| issue.to_diagnostic(&tree.registry))
        .collect::<Vec<_>>();
    let analysis = analyze(
        &tree.snapshot,
        &tree.registry,
        tree.includes.clone(),
        loader_diagnostics,
    );
    analysis
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.as_str().to_owned())
        .collect()
}

#[test]
fn lab_broken_emits_exactly_the_seeded_cross_file_errors() {
    let counts = analyze_fixture("lab-broken");
    assert_eq!(
        (counts.errors, counts.warnings),
        (4, 2),
        "lab-broken must emit 4 errors and 2 warnings, got {counts:?}"
    );
}

#[test]
fn lab_broken_contains_all_seeded_codes() {
    let codes = codes_of("lab-broken");
    for expected in ["DNS-001", "NET-001", "NET-002", "TLS-001", "ENV-001"] {
        assert!(
            codes.iter().any(|code| code == expected),
            "missing {expected} in {codes:?}"
        );
    }
    let tls_count = codes.iter().filter(|code| *code == "TLS-001").count();
    assert_eq!(tls_count, 2);
}

#[test]
fn lab_broken_exit_semantics() {
    let counts = analyze_fixture("lab-broken");
    assert!(counts.has_errors(), "check must exit 1 on lab-broken");
}

#[test]
fn lab_clean_is_silent() {
    let counts = analyze_fixture("lab-clean");
    assert_eq!(
        (counts.errors, counts.warnings, counts.infos),
        (0, 0, 0),
        "lab-clean must emit NOTHING, got {counts:?}"
    );
}

#[test]
fn lab_broken_dns_001_carries_the_suspect_related_span() {
    let tree = load_root(&fixture("lab-broken")).expect("fixture loads");
    let analysis = analyze(
        &tree.snapshot,
        &tree.registry,
        tree.includes.clone(),
        Vec::new(),
    );
    let dns = analysis
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code.as_str() == "DNS-001")
        .expect("DNS-001 present");
    assert_eq!(dns.severity, Severity::Error);
    assert_eq!(dns.related_spans.len(), 1);
    let related = &dns.related_spans[0];
    let content = tree
        .registry
        .content(related.span.file_id)
        .expect("related span in a registered file");
    let line = content
        .lines()
        .nth(related.span.line - 1)
        .expect("related line exists");
    assert!(
        line.contains("api.lab.local"),
        "related span must underline the suspect record, got: {line}"
    );
}

#[test]
fn lab_broken_env_001_is_warning_and_net_002_warns() {
    let tree = load_root(&fixture("lab-broken")).expect("fixture loads");
    let analysis = analyze(
        &tree.snapshot,
        &tree.registry,
        tree.includes.clone(),
        Vec::new(),
    );
    let env = analysis
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code.as_str() == "ENV-001")
        .expect("ENV-001 present");
    assert_eq!(env.severity, Severity::Warning);
    let net = analysis
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code.as_str() == "NET-002")
        .expect("NET-002 present");
    assert_eq!(net.severity, Severity::Warning);
}

#[test]
fn lab_broken_has_no_loader_issues() {
    let tree = load_root(&fixture("lab-broken")).expect("fixture loads");
    assert!(tree.issues.is_empty(), "issues: {:?}", tree.issues);
}

#[test]
fn lab_broken_includes_graph_is_wired() {
    let tree = load_root(&fixture("lab-broken")).expect("fixture loads");
    assert_eq!(tree.includes.len(), 2);
    let paths: Vec<String> = tree
        .includes
        .iter()
        .map(|(from, to)| {
            format!(
                "{} -> {}",
                tree.registry.path(*from).unwrap().display(),
                tree.registry.path(*to).unwrap().display()
            )
        })
        .collect();
    assert!(
        paths
            .iter()
            .any(|p| p.contains("nginx.conf") && p.contains("api.conf")),
        "includes: {paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|p| p.contains("named.conf") && p.contains("db.lab.local")),
        "includes: {paths:?}"
    );
}
