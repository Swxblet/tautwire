//! MCP server over stdio (phase 5).
//! Strict JSON-RPC 2.0, newline-delimited. stdout carries ONLY protocol
//! frames; every log or error goes to stderr so frames never corrupt.
//! Safety rail (SPEC phase 5): the tool list is closed and read-only
//! except for `propose_changes`, which simulates a plan and stores it in
//! `state_dir`. No tool writes under `--root`, and no apply / rollback /
//! write_file / exec tool exists (asserted by the integration tests).

use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use tautwire_core::graph;
use tautwire_core::ir::{Diagnostic, SeverityCounts};
use tautwire_core::plan::{ChangeOp, PlanStatus};
use tautwire_ops::fs_loader::load_root;
use tautwire_ops::store::{list_pending_plans, save_pending_plan};
use tautwire_ops::{ProposeError, propose_plan};

use crate::i18n::Locale;

/// MCP protocol version advertised in the initialize handshake.
const PROTOCOL_VERSION: &str = "2024-11-05";

/// Runs the MCP server until stdin reaches EOF.
/// # Errors
/// Any I/O or engine failure is reported to stderr; a protocol failure
/// answers the offending request instead of killing the server.
pub fn run(root: &Path, state_dir: &Path, locale: Locale) -> Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.context("reading MCP frame")?;
        if line.trim().is_empty() {
            continue;
        }
        let response = handle_frame(line.trim(), root, state_dir, locale);
        if let Some(payload) = response {
            writeln!(stdout, "{payload}").context("writing MCP frame")?;
            stdout.flush().context("flushing MCP frame")?;
        }
    }
    Ok(())
}

/// Handles one frame and returns the JSON response line, if any
/// (notifications produce no response).
fn handle_frame(frame: &str, root: &Path, state_dir: &Path, locale: Locale) -> Option<String> {
    let request: Value = match serde_json::from_str(frame) {
        Ok(value) => value,
        Err(error) => {
            return Some(error_response(
                Value::Null,
                -32700,
                &format!("parse error: {error}"),
            ));
        }
    };

    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let is_notification = request.get("id").is_none();

    match method {
        "initialize" => Some(success_response(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "tautwire",
                    "version": env!("CARGO_PKG_VERSION"),
                },
            }),
        )),
        "notifications/initialized" => {
            if is_notification {
                None
            } else {
                Some(error_response(id, -32601, "initialized is a notification"))
            }
        }
        "tools/list" => Some(success_response(id, json!({ "tools": tool_specs() }))),
        "tools/call" => match call_tool(request.get("params"), root, state_dir, locale) {
            Ok(result) => Some(success_response(
                id,
                json!({
                    "content": [{ "type": "text", "text": result.to_string() }],
                }),
            )),
            Err(tool_error) => Some(success_response(
                id,
                json!({
                    "content": [{ "type": "text", "text": tool_error.to_string() }],
                    "isError": true,
                }),
            )),
        },
        other => {
            if is_notification && other.starts_with("notifications/") {
                return None;
            }
            Some(error_response(
                id,
                -32601,
                &format!("method not found: {other}"),
            ))
        }
    }
}

/// Tool descriptions (closed list: read-only plus propose_changes).
fn tool_specs() -> Vec<Value> {
    vec![
        tool(
            "inspect_topology",
            "Full topology graph: nodes with file/line, edges and file includes.",
            empty_schema(),
        ),
        tool(
            "get_diagnostics",
            "All diagnostics with codes, severities, files, spans, messages and help.",
            empty_schema(),
        ),
        tool(
            "list_services",
            "Compose services with image, networks and published ports.",
            empty_schema(),
        ),
        tool(
            "read_config_summary",
            "Snapshot summary: every file with its kind and existence.",
            empty_schema(),
        ),
        tool(
            "list_pending_plans",
            "Pending plan queue with status and diagnostics deltas.",
            empty_schema(),
        ),
        tool(
            "show_plan",
            "One pending plan in full, including its unified diff.",
            schema_required("plan_id"),
        ),
        tool(
            "propose_changes",
            "Simulates a list of ChangeOps, stores the plan in pending_plans/ and returns \
              plan_id, status, diff and diagnostics. Never writes under --root.",
            schema_ops(),
        ),
    ]
}

fn tool(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
    })
}

fn empty_schema() -> Value {
    json!({ "type": "object", "properties": {} })
}

fn schema_required(field: &str) -> Value {
    json!({
        "type": "object",
        "properties": {
            field: { "type": "string", "description": format!("{field} to look up") },
        },
        "required": [field],
    })
}

fn schema_ops() -> Value {
    json!({
        "type": "object",
        "properties": {
            "ops": {
                "type": "array",
                "description": "ChangeOps to simulate (tagged with a type field).",
                "items": { "type": "object" },
            },
        },
        "required": ["ops"],
    })
}

/// Dispatches a tools/call request. Ok carries the tool result; Err is a
/// clean tool-level error (isError frame).
fn call_tool(
    params: Option<&Value>,
    root: &Path,
    state_dir: &Path,
    locale: Locale,
) -> Result<Value, Value> {
    let params = params.cloned().unwrap_or(Value::Null);
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let tree = load_root(root)
        .map_err(|error| json!({ "error": format!("failed to load --root: {error:#}") }))?;
    let loader_diagnostics: Vec<Diagnostic> = tree
        .issues
        .iter()
        .filter_map(|issue| issue.to_diagnostic(&tree.registry))
        .collect();
    let analysis = tautwire_core::analyze(
        &tree.snapshot,
        &tree.registry,
        tree.includes.clone(),
        loader_diagnostics,
    );

    match name.as_str() {
        "inspect_topology" => {
            let json_text = graph::to_json(&analysis.ir, &tree.registry)
                .map_err(|error| json!({ "error": format!("{error}") }))?;
            serde_json::from_str(&json_text)
                .map_err(|error| json!({ "error": format!("topology serialization: {error}") }))
        }
        "get_diagnostics" => {
            let diagnostics: Vec<Value> = analysis
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic_json(diagnostic, &tree.registry, locale))
                .collect();
            let counts = SeverityCounts::count_of(&analysis.diagnostics);
            Ok(json!({
                "summary": { "errors": counts.errors, "warnings": counts.warnings },
                "diagnostics": diagnostics,
            }))
        }
        "list_services" => {
            use tautwire_core::ir::{IrNode, PublishedPort};
            let nodes = graph::node_rows(&analysis.ir);
            let ports: Vec<&PublishedPort> = nodes
                .iter()
                .filter_map(|(_, node)| match node {
                    IrNode::PublishedPort(port) => Some(port),
                    _ => None,
                })
                .collect();
            let mut services = Vec::new();
            for (_, node) in &nodes {
                let IrNode::ComposeService {
                    name,
                    image,
                    networks,
                    ..
                } = node
                else {
                    continue;
                };
                let service_ports: Vec<String> = ports
                    .iter()
                    .filter(|port| port.service == *name)
                    .map(|port| {
                        format!(
                            "{}:{}->{}",
                            port.host_ip.as_deref().unwrap_or("0.0.0.0"),
                            port.host_port,
                            port.container_port
                        )
                    })
                    .collect();
                services.push(json!({
                    "name": name,
                    "image": image,
                    "networks": networks,
                    "published_ports": service_ports,
                }));
            }
            Ok(json!({ "services": services }))
        }
        "read_config_summary" => {
            let files: Vec<Value> = tree
                .snapshot
                .files
                .iter()
                .map(|(rel, entry)| {
                    json!({
                        "path": rel.to_string_lossy(),
                        "kind": kind_label(&entry.kind),
                        "exists": entry.exists,
                    })
                })
                .collect();
            Ok(json!({
                "root": tree.root_display.to_string_lossy(),
                "files": files,
            }))
        }
        "list_pending_plans" => {
            let plans = list_pending_plans(state_dir)
                .map_err(|error| json!({ "error": format!("failed to list plans: {error:#}") }))?;
            let rows: Vec<Value> = plans
                .iter()
                .map(|plan| {
                    let before = SeverityCounts::count_of(&plan.diagnostics_before);
                    let after = SeverityCounts::count_of(&plan.diagnostics_after);
                    json!({
                        "plan_id": plan.plan_id,
                        "status": status_word(plan.status),
                        "ops": plan.ops.len(),
                        "errors_before": before.errors,
                        "errors_after": after.errors,
                        "blocked_reason": plan.blocked_reason,
                    })
                })
                .collect();
            Ok(json!({ "pending_plans": rows }))
        }
        "show_plan" => {
            let plan_id = params
                .get("arguments")
                .and_then(|args| args.get("plan_id"))
                .and_then(Value::as_str)
                .ok_or_else(|| json!({ "error": "missing plan_id argument" }))?;
            let plans = list_pending_plans(state_dir)
                .map_err(|error| json!({ "error": format!("failed to list plans: {error:#}") }))?;
            let plan = plans
                .iter()
                .find(|plan| plan.plan_id == plan_id)
                .ok_or_else(|| json!({ "error": format!("plan not found: {plan_id}") }))?;
            serde_json::to_value(plan)
                .map_err(|error| json!({ "error": format!("serialization: {error}") }))
        }
        "propose_changes" => {
            let ops = params
                .get("arguments")
                .and_then(|args| args.get("ops"))
                .cloned()
                .ok_or_else(|| json!({ "error": "missing ops argument" }))?;
            let ops: Vec<ChangeOp> = serde_json::from_value(ops)
                .map_err(|error| json!({ "error": format!("invalid ChangeOp: {error}") }))?;
            let plan = propose_plan(&tree, ops).map_err(|error| match error {
                ProposeError::Invalid(invalid) => json!({ "error": format!("{invalid:#}") }),
                ProposeError::Ops(ops_error) => json!({ "error": format!("{ops_error:#}") }),
            })?;
            save_pending_plan(state_dir, &plan)
                .map_err(|error| json!({ "error": format!("failed to save plan: {error:#}") }))?;
            Ok(json!({
                "plan_id": plan.plan_id,
                "status": status_word(plan.status),
                "blocked_reason": plan.blocked_reason,
                "diff": plan.diffs.iter().map(|d| d.unified.clone()).collect::<Vec<_>>(),
                "diagnostics_before": plan.diagnostics_before.iter()
                    .map(|d| diagnostic_json(d, &tree.registry, locale)).collect::<Vec<_>>(),
                "diagnostics_after": plan.diagnostics_after.iter()
                    .map(|d| diagnostic_json(d, &tree.registry, locale)).collect::<Vec<_>>(),
                "external_checks": plan.external_checks,
            }))
        }
        other => Err(json!({ "error": format!("unknown tool: {other}") })),
    }
}

/// Serializes one diagnostic with rendered message and help.
fn diagnostic_json(
    diagnostic: &Diagnostic,
    registry: &tautwire_core::ir::SourceRegistry,
    locale: Locale,
) -> Value {
    let span = diagnostic.primary_span;
    let file = registry
        .path(span.file_id)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    json!({
        "code": diagnostic.code.as_str(),
        "severity": diagnostic.severity.to_string(),
        "message": crate::i18n::message(locale, &diagnostic.kind),
        "help": crate::i18n::help(locale, &diagnostic.kind),
        "file": file,
        "line": span.line,
    })
}

fn status_word(status: PlanStatus) -> &'static str {
    match status {
        PlanStatus::Applicable => "applicable",
        PlanStatus::Blocked => "blocked",
    }
}

fn kind_label(kind: &tautwire_core::snapshot::FileKind) -> String {
    use tautwire_core::snapshot::FileKind;
    match kind {
        FileKind::NginxConfig => "nginx".to_owned(),
        FileKind::BindConfig => "bind-conf".to_owned(),
        FileKind::BindZone { origin } => format!("bind-zone {origin}"),
        FileKind::ComposeYaml => "compose".to_owned(),
        FileKind::DotEnv => "dotenv".to_owned(),
        FileKind::TlsAsset => "tls".to_owned(),
        FileKind::Other => "other".to_owned(),
    }
}

fn success_response(id: Value, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string()
}

fn error_response(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
    .to_string()
}
