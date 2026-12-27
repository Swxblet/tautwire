//! Projects engine data into plain view rows for the TUI (which holds
//! no parsing, graph or validation logic per the SPEC) and hosts the
//! shared post-write verification hook used by CLI and TUI.

use std::path::Path;

use anyhow::{Context, Result};
use tautwire_core::graph::Ir;
use tautwire_core::ir::{Diagnostic, IrNode, NetworkScope, SeverityCounts, SourceRegistry};
use tautwire_core::plan::{ChangeOp, Plan, PlanStatus, VerificationResult};
use tautwire_core::{analyze, graph};
use tautwire_ops::backup::apply_plan;
use tautwire_ops::fs_loader::load_root;
use tautwire_ops::store::{list_applied_plans, list_pending_plans};
use tautwire_ops::verifier;

use crate::i18n::{self, Locale};


#[derive(Debug, Clone, PartialEq)]
pub struct TopologyEntry {
    pub section: &'static str,
    pub label: String,
    pub badge: Option<String>,
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionRow {
    pub from: usize,
    pub to: usize,
    pub edge: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiagnosticRow {
    pub code: String,
    pub severity: String,
    pub file: String,
    pub line: usize,
    pub message: String,
    pub help: Option<String>,
    pub snippet: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlanRow {
    pub plan_id: String,
    /// "applicable" | "blocked".
    pub status: String,
    pub ops: String,
    pub errors_before: usize,
    pub errors_after: usize,
    pub warnings_before: usize,
    pub warnings_after: usize,
    pub diff: String,
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ViewData {
    pub root_display: String,
    pub checked_files: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub topology: Vec<TopologyEntry>,
    pub connections: Vec<ConnectionRow>,
    pub diagnostics: Vec<DiagnosticRow>,
    pub pending: Vec<PlanRow>,
    pub applied: Vec<PlanRow>,
}


/// # Errors
pub fn load_view(root: &Path, state_dir: &Path, locale: Locale) -> Result<ViewData> {
    let tree =
        load_root(root).with_context(|| format!("loading analysis root `{}`", root.display()))?;
    let loader_diagnostics = tree
        .issues
        .iter()
        .filter_map(|issue| issue.to_diagnostic(&tree.registry))
        .collect();
    let analysis = analyze(
        &tree.snapshot,
        &tree.registry,
        tree.includes.clone(),
        loader_diagnostics,
    );

    let topology = project_topology(&analysis.ir, &tree.registry);
    let connections = project_connections(&analysis.ir, &topology);
    let diagnostics = project_diagnostics(&analysis.diagnostics, &tree.registry, locale);
    let pending = project_plans(&list_pending_plans(state_dir).unwrap_or_default());
    let applied = project_plans(&list_applied_plans(state_dir).unwrap_or_default());
    let counts = SeverityCounts::count_of(&analysis.diagnostics);

    Ok(ViewData {
        root_display: tree.root_display.to_string_lossy().into_owned(),
        checked_files: tree
            .snapshot
            .files
            .values()
            .filter(|entry| entry.kind.is_parseable())
            .count(),
        error_count: counts.errors,
        warning_count: counts.warnings,
        topology,
        connections,
        diagnostics,
        pending,
        applied,
    })
}

fn project_topology(ir: &Ir, registry: &SourceRegistry) -> Vec<TopologyEntry> {
    let mut entries = Vec::new();
    for index in ir.graph.node_indices() {
        let node = &ir.graph[index];
        let span = graph::node_span(node);
        let file = registry
            .path(span.file_id)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (section, label, badge) = match node {
            IrNode::DnsZone { origin, .. } => ("dns", format!("zone {origin}"), None),
            IrNode::DnsRecord(record) => (
                "dns",
                graph::node_label(node),
                record.missing_trailing_dot_suspect.then(|| "!".to_owned()),
            ),
            IrNode::NginxServer {
                server_names: _,
                scope,
                ..
            } => ("nginx", graph::node_label(node), Some(scope_badge(scope))),
            IrNode::NginxLocation { .. } => ("nginx", graph::node_label(node), None),
            IrNode::NginxUpstream { .. } => ("nginx", graph::node_label(node), None),
            IrNode::TlsCertPath { .. } => ("nginx", graph::node_label(node), None),
            IrNode::ComposeService { .. } => ("compose", graph::node_label(node), None),
            IrNode::PublishedPort(port) => (
                "compose",
                graph::node_label(node),
                port.host_ip.is_none().then(|| "0.0.0.0".to_owned()),
            ),
            IrNode::DockerNetwork { .. } => ("compose", graph::node_label(node), None),
            IrNode::EnvVar { .. } => ("env", graph::node_label(node), None),
            IrNode::EnvReference { .. } => ("env", graph::node_label(node), None),
        };
        entries.push(TopologyEntry {
            section,
            label,
            badge,
            file,
            line: span.line,
        });
    }
    entries
}

fn scope_badge(scope: &NetworkScope) -> String {
    match scope {
        NetworkScope::Host => "host".to_owned(),
        NetworkScope::DockerNetwork(name) => format!("net:{name}"),
    }
}

fn project_connections(ir: &Ir, topology: &[TopologyEntry]) -> Vec<ConnectionRow> {
    graph::edge_rows(ir)
        .into_iter()
        .filter(|(from, to, _)| *from < topology.len() && *to < topology.len())
        .map(|(from, to, edge)| ConnectionRow {
            from,
            to,
            edge: edge.to_string(),
        })
        .collect()
}

fn project_diagnostics(
    diagnostics: &[Diagnostic],
    registry: &SourceRegistry,
    locale: Locale,
) -> Vec<DiagnosticRow> {
    diagnostics
        .iter()
        .map(|diagnostic| {
            let span = diagnostic.primary_span;
            let file = registry
                .path(span.file_id)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let content = registry.content(span.file_id).unwrap_or_default();
            DiagnosticRow {
                code: diagnostic.code.as_str().to_owned(),
                severity: diagnostic.severity.to_string(),
                file,
                line: span.line,
                message: i18n::message(locale, &diagnostic.kind),
                help: i18n::help(locale, &diagnostic.kind),
                snippet: numbered_snippet(content, span.line),
            }
        })
        .collect()
}

fn numbered_snippet(content: &str, line: usize) -> Vec<String> {
    let total = content.lines().count();
    let start = line.saturating_sub(2).max(1);
    let end = (line + 2).min(total.max(1));
    let mut snippet = Vec::new();
    for (idx, text) in content.lines().enumerate() {
        let number = idx + 1;
        if number >= start && number <= end {
            snippet.push(format!("{number:>4} | {text}"));
        }
    }
    snippet
}

fn project_plans(plans: &[Plan]) -> Vec<PlanRow> {
    plans
        .iter()
        .map(|plan| {
            let before = SeverityCounts::count_of(&plan.diagnostics_before);
            let after = SeverityCounts::count_of(&plan.diagnostics_after);
            let ops = ops_summary(&plan.ops);
            PlanRow {
                plan_id: plan.plan_id.clone(),
                status: match plan.status {
                    PlanStatus::Applicable => "applicable".to_owned(),
                    PlanStatus::Blocked => "blocked".to_owned(),
                },
                ops,
                errors_before: before.errors,
                errors_after: after.errors,
                warnings_before: before.warnings,
                warnings_after: after.warnings,
                diff: plan
                    .diffs
                    .iter()
                    .map(|diff| diff.unified.clone())
                    .collect::<Vec<_>>()
                    .join("\n"),
                blocked_reason: plan.blocked_reason.clone(),
            }
        })
        .collect()
}

fn ops_summary(ops: &[ChangeOp]) -> String {
    match ops.len() {
        0 => "no ops".to_owned(),
        1 => describe_op(&ops[0]),
        n => format!("{n} ops: {}", describe_op(&ops[0])),
    }
}

fn describe_op(op: &ChangeOp) -> String {
    match op {
        ChangeOp::UpsertDnsRecord {
            zone,
            name,
            record_type,
            ..
        } => format!("dns-set {name} {record_type} in {zone}"),
        ChangeOp::RemoveDnsRecord {
            zone,
            name,
            record_type,
        } => format!("dns-remove {name} {record_type} from {zone}"),
        ChangeOp::UpsertProxyRoute {
            server_name,
            path,
            target,
            ..
        } => format!("route-set {server_name}{path} -> {target}"),
        ChangeOp::RemoveProxyRoute { server_name, path } => {
            format!("route-remove {server_name}{path}")
        }
        ChangeOp::SetServiceImageTag {
            service, new_tag, ..
        } => format!("image-tag {service} -> {new_tag}"),
    }
}


pub fn run_post_verification(root: &Path) -> Vec<VerificationResult> {
    let Ok(tree) = load_root(root) else {
        return Vec::new();
    };
    match verifier::stage_tree(root, &tree.snapshot, &std::collections::BTreeMap::new()) {
        Ok(staging) => verifier::verify_staged(&staging, &tree.snapshot),
        Err(_) => Vec::new(),
    }
}

/// # Errors
pub fn apply_plan_with_verification(
    root: &Path,
    state_dir: &Path,
    plan: &Plan,
) -> anyhow::Result<()> {
    let hook = |root: &Path| run_post_verification(root);
    apply_plan(root, state_dir, plan, Some(&hook))
        .with_context(|| format!("applying plan `{}`", plan.plan_id))
}
