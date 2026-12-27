//! Typed ChangeOps with strict validation and pure in-memory plan
//! simulation (SPEC sections 2 and 5): proposed files, unified diffs,
//! before/after diagnostics and Blocked semantics.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::graph;
use crate::ir::{
    Diagnostic, DiagnosticCode, DnsRecordType, FileId, IrNode, SeverityCounts, SourceRegistry,
    normalize_server_fqdn, normalize_zone_name,
};
use crate::snapshot::Snapshot;
use crate::{analyze, patch};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum ChangeOp {
    UpsertDnsRecord {
        zone: String,
        name: String,
        record_type: DnsRecordType,
        value: String,
        ttl: Option<u32>,
    },
    RemoveDnsRecord {
        zone: String,
        name: String,
        record_type: DnsRecordType,
    },
    UpsertProxyRoute {
        server_name: String,
        path: String,
        target: String,
        tls_cert: Option<String>,
    },
    RemoveProxyRoute {
        server_name: String,
        path: String,
    },
    SetServiceImageTag {
        compose_file: PathBuf,
        service: String,
        new_tag: String,
    },
}

#[derive(Debug, Clone, PartialEq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "reason")]
pub enum OpValidationError {
    #[error("line breaks are not allowed in {field}")]
    LineBreak { field: String },
    #[error("character `{char}` is not allowed in {field}")]
    ForbiddenChar { field: String, char: String },
    #[error("path `{path}` escapes the analysis root")]
    PathTraversal { path: String },
    #[error("absolute paths are not allowed: `{path}`")]
    AbsolutePath { path: String },
    #[error("`{value}` is not a valid DNS name")]
    InvalidDnsName { value: String },
    #[error("`{value}` is not a valid {record_type} record value")]
    InvalidRecordValue { record_type: String, value: String },
    #[error("ttl {value} is out of range (0..={max})")]
    TtlOutOfRange { value: u32, max: u32 },
    #[error("`{value}` is not a valid Docker tag")]
    InvalidDockerTag { value: String },
    #[error("`{value}` is not a valid http(s) proxy target")]
    InvalidProxyTarget { value: String },
    #[error("`{value}` is not a valid location path (expected `/...` or `@name`)")]
    InvalidLocationPath { value: String },
}

pub const MAX_TTL: u32 = 604_800;

impl ChangeOp {
    /// # Errors
    pub fn validate(&self) -> Result<(), OpValidationError> {
        use OpValidationError::*;
        match self {
            Self::UpsertDnsRecord {
                zone,
                name,
                record_type,
                value,
                ttl,
            } => {
                validate_dns_name("zone", zone)?;
                validate_dns_name("name", name)?;
                validate_record_value(record_type.clone(), value)?;
                if let Some(ttl) = ttl
                    && *ttl > MAX_TTL
                {
                    return Err(TtlOutOfRange {
                        value: *ttl,
                        max: MAX_TTL,
                    });
                }
            }
            Self::RemoveDnsRecord { zone, name, .. } => {
                validate_dns_name("zone", zone)?;
                validate_dns_name("name", name)?;
            }
            Self::UpsertProxyRoute {
                server_name,
                path,
                target,
                tls_cert,
            } => {
                validate_dns_name("server_name", server_name)?;
                validate_location_path(path)?;
                validate_proxy_target(target)?;
                if let Some(cert) = tls_cert {
                    validate_relative_path(cert)?;
                }
            }
            Self::RemoveProxyRoute { server_name, path } => {
                validate_dns_name("server_name", server_name)?;
                validate_location_path(path)?;
            }
            Self::SetServiceImageTag {
                compose_file,
                service,
                new_tag,
            } => {
                validate_relative_path(&compose_file.to_string_lossy())?;
                validate_service_name(service)?;
                validate_docker_tag(new_tag)?;
            }
        }
        Ok(())
    }
}

fn validate_plain_text(field: &'static str, value: &str) -> Result<(), OpValidationError> {
    if value.contains('\n') || value.contains('\r') {
        return Err(OpValidationError::LineBreak {
            field: field.to_owned(),
        });
    }
    for forbidden in [';', '{', '}'] {
        if value.contains(forbidden) {
            return Err(OpValidationError::ForbiddenChar {
                field: field.to_owned(),
                char: forbidden.to_string(),
            });
        }
    }
    Ok(())
}

fn validate_dns_name(field: &'static str, value: &str) -> Result<(), OpValidationError> {
    validate_plain_text(field, value)?;
    let trimmed = value.trim();
    let candidate = trimmed.trim_end_matches('.');
    if candidate.is_empty() {
        return Err(OpValidationError::InvalidDnsName {
            value: value.to_owned(),
        });
    }
    for label in candidate.split('.') {
        if label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(OpValidationError::InvalidDnsName {
                value: value.to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_record_value(record_type: DnsRecordType, value: &str) -> Result<(), OpValidationError> {
    validate_plain_text("value", value)?;
    let ok = match record_type {
        DnsRecordType::A => value.parse::<std::net::Ipv4Addr>().is_ok(),
        DnsRecordType::Aaaa => value.parse::<std::net::Ipv6Addr>().is_ok(),
        DnsRecordType::Cname => validate_dns_name("value", value).is_ok(),
        _ => !value.trim().is_empty(),
    };
    if !ok {
        return Err(OpValidationError::InvalidRecordValue {
            record_type: record_type.to_string(),
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_relative_path(value: &str) -> Result<(), OpValidationError> {
    validate_plain_text("path", value)?;
    let trimmed = value.trim();
    if trimmed.starts_with('/') {
        return Err(OpValidationError::AbsolutePath {
            path: value.to_owned(),
        });
    }
    for segment in trimmed.split('/') {
        if segment == ".." {
            return Err(OpValidationError::PathTraversal {
                path: value.to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_service_name(value: &str) -> Result<(), OpValidationError> {
    validate_plain_text("service", value)?;
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(OpValidationError::InvalidDnsName {
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_docker_tag(value: &str) -> Result<(), OpValidationError> {
    validate_plain_text("new_tag", value)?;
    if value.is_empty()
        || value.len() > 128
        || value.starts_with('.')
        || value.starts_with('-')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(OpValidationError::InvalidDockerTag {
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_proxy_target(value: &str) -> Result<(), OpValidationError> {
    validate_plain_text("target", value)?;
    let Some((scheme, rest)) = value.split_once("://") else {
        return Err(OpValidationError::InvalidProxyTarget {
            value: value.to_owned(),
        });
    };
    if scheme != "http" && scheme != "https" {
        return Err(OpValidationError::InvalidProxyTarget {
            value: value.to_owned(),
        });
    }
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(OpValidationError::InvalidProxyTarget {
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_location_path(value: &str) -> Result<(), OpValidationError> {
    validate_plain_text("path", value)?;
    if !(value.starts_with('/') || value.starts_with('@')) || value.contains(' ') {
        return Err(OpValidationError::InvalidLocationPath {
            value: value.to_owned(),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    Applicable,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileDiff {
    pub rel_path: PathBuf,
    pub unified: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationResult {
    pub tool: String,
    pub status: VerificationStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum VerificationStatus {
    Pass,
    Failed { output: String },
    Skipped { reason: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationTarget {
    LocalHost,
    ContainerExec {
        engine: ContainerEngine,
        container: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerEngine {
    Docker,
    Podman,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub plan_id: String,
    pub created_at: String,
    pub root_path: PathBuf,
    pub source_hashes: BTreeMap<PathBuf, String>,
    pub ops: Vec<ChangeOp>,
    pub proposed_files: BTreeMap<PathBuf, String>,
    pub diffs: Vec<FileDiff>,
    pub diagnostics_before: Vec<Diagnostic>,
    pub diagnostics_after: Vec<Diagnostic>,
    pub external_checks: Vec<VerificationResult>,
    pub status: PlanStatus,
    pub blocked_reason: Option<String>,
}

impl Plan {
    pub fn is_applicable(&self) -> bool {
        self.status == PlanStatus::Applicable
    }
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum PlanError {
    #[error("operation #{index} is invalid: {validation}")]
    InvalidOp {
        index: usize,
        #[source]
        validation: OpValidationError,
    },
}

#[derive(Debug, Clone)]
pub struct SimulateRequest<'a> {
    pub snapshot: &'a Snapshot,
    pub registry: &'a SourceRegistry,
    pub includes: Vec<(FileId, FileId)>,
    pub loader_diagnostics: Vec<Diagnostic>,
    pub ops: Vec<ChangeOp>,
    pub plan_id: String,
    pub created_at: String,
    pub root_path: PathBuf,
    pub today: u32,
}

/// # Errors
pub fn simulate(request: SimulateRequest<'_>) -> Result<Plan, PlanError> {
    for (index, op) in request.ops.iter().enumerate() {
        if let Err(validation) = op.validate() {
            return Err(PlanError::InvalidOp { index, validation });
        }
    }

    let before = analyze(
        request.snapshot,
        request.registry,
        request.includes.clone(),
        request.loader_diagnostics.clone(),
    );

    let mut working: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut blocked_reason: Option<String> = None;

    for op in &request.ops {
        if blocked_reason.is_some() {
            break;
        }
        let outcome = apply_op_in_memory(&request, &before.ir, &mut working, op, request.today);
        if let Err(error) = outcome {
            blocked_reason = Some(error.to_string());
        }
    }

    let mut proposed_files: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut source_hashes: BTreeMap<PathBuf, String> = BTreeMap::new();
    for (rel, after) in &working {
        let Some((_, source)) = request
            .registry
            .iter()
            .find(|(_, source)| &source.rel_path == rel)
        else {
            continue;
        };
        if *after == source.content {
            continue;
        }
        proposed_files.insert(rel.clone(), after.clone());
        let sha = request
            .snapshot
            .entry(rel)
            .map(|entry| entry.sha256.clone())
            .unwrap_or_default();
        source_hashes.insert(rel.clone(), sha);
    }

    let diffs: Vec<FileDiff> = proposed_files
        .iter()
        .map(|(rel, after)| {
            let before_content: &str = request
                .registry
                .iter()
                .find(|(_, source)| &source.rel_path == rel)
                .map(|(_, source)| source.content.as_str())
                .unwrap_or_default();
            FileDiff {
                rel_path: rel.clone(),
                unified: unified_diff(before_content, after, rel),
            }
        })
        .collect();

    let (after_snapshot, after_registry) = materialize(request.snapshot, &proposed_files);
    let after = analyze(
        &after_snapshot,
        &after_registry,
        request.includes.clone(),
        Vec::new(),
    );
    let mut diagnostics_after = after.diagnostics;
    for diagnostic in &request.loader_diagnostics {
        diagnostics_after.push(diagnostic.clone());
    }
    diagnostics_after.sort_by_key(Diagnostic::sort_key);

    let parse_before = before
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == DiagnosticCode::Parse001)
        .count();
    let parse_after = diagnostics_after
        .iter()
        .filter(|diagnostic| diagnostic.code == DiagnosticCode::Parse001)
        .count();
    let errors_before = before.counts.errors;
    let errors_after = SeverityCounts::count_of(&diagnostics_after).errors;

    let status = if blocked_reason.is_some() {
        PlanStatus::Blocked
    } else if errors_after > errors_before {
        blocked_reason = Some(format!(
            "the change introduces new Error diagnostics ({errors_before} -> {errors_after})"
        ));
        PlanStatus::Blocked
    } else if parse_after > parse_before {
        blocked_reason = Some("the change breaks parsing of a target file".to_owned());
        PlanStatus::Blocked
    } else {
        PlanStatus::Applicable
    };

    Ok(Plan {
        plan_id: request.plan_id,
        created_at: request.created_at,
        root_path: request.root_path,
        source_hashes,
        ops: request.ops.clone(),
        proposed_files,
        diffs,
        diagnostics_before: before.diagnostics,
        diagnostics_after,
        external_checks: Vec::new(),
        status,
        blocked_reason,
    })
}

fn apply_op_in_memory(
    request: &SimulateRequest<'_>,
    ir: &graph::Ir,
    working: &mut BTreeMap<PathBuf, String>,
    op: &ChangeOp,
    today: u32,
) -> Result<(), patch::PatchError> {
    match op {
        ChangeOp::SetServiceImageTag {
            compose_file,
            service,
            new_tag,
        } => {
            let (rel, content) = content_of(request, working, compose_file)?;
            let outcome = patch::set_service_image_tag(&content, service, new_tag)?;
            working.insert(rel, outcome.after);
        }
        ChangeOp::UpsertDnsRecord {
            zone,
            name,
            record_type,
            value,
            ttl,
        } => {
            let rel = resolve_zone_file(request, ir, zone)
                .ok_or_else(|| patch::PatchError::ZoneNotFound { zone: zone.clone() })?;
            let (rel, content) = content_of(request, working, &rel)?;
            let outcome = patch::upsert_dns_record(
                &content,
                zone,
                name,
                record_type.clone(),
                value,
                *ttl,
                today,
            )?;
            working.insert(rel, outcome.after);
        }
        ChangeOp::RemoveDnsRecord {
            zone,
            name,
            record_type,
        } => {
            let rel = resolve_zone_file(request, ir, zone)
                .ok_or_else(|| patch::PatchError::ZoneNotFound { zone: zone.clone() })?;
            let (rel, content) = content_of(request, working, &rel)?;
            let outcome =
                patch::remove_dns_record(&content, zone, name, record_type.clone(), today)?;
            working.insert(rel, outcome.after);
        }
        ChangeOp::UpsertProxyRoute {
            server_name,
            path,
            target,
            tls_cert,
        } => {
            let rel = resolve_server_file(request, ir, server_name).ok_or_else(|| {
                patch::PatchError::ServerNotFound {
                    server_name: server_name.clone(),
                }
            })?;
            let (rel, content) = content_of(request, working, &rel)?;
            let outcome = patch::upsert_proxy_route(
                &content,
                server_name,
                path,
                target,
                tls_cert.as_deref(),
            )?;
            working.insert(rel, outcome.after);
        }
        ChangeOp::RemoveProxyRoute { server_name, path } => {
            let rel = resolve_server_file(request, ir, server_name).ok_or_else(|| {
                patch::PatchError::ServerNotFound {
                    server_name: server_name.clone(),
                }
            })?;
            let (rel, content) = content_of(request, working, &rel)?;
            let outcome = patch::remove_proxy_route(&content, server_name, path)?;
            working.insert(rel, outcome.after);
        }
    }
    Ok(())
}

fn content_of(
    request: &SimulateRequest<'_>,
    working: &BTreeMap<PathBuf, String>,
    rel: &PathBuf,
) -> Result<(PathBuf, String), patch::PatchError> {
    if let Some(content) = working.get(rel) {
        return Ok((rel.clone(), content.clone()));
    }
    let Some(file_id) = request.registry.file_id(rel) else {
        return Err(patch::PatchError::FileNotRegistered {
            rel_path: rel.clone(),
        });
    };
    let content =
        request
            .registry
            .content(file_id)
            .map_err(|_| patch::PatchError::FileNotRegistered {
                rel_path: rel.clone(),
            })?;
    Ok((rel.clone(), content.to_owned()))
}

fn resolve_zone_file(request: &SimulateRequest<'_>, ir: &graph::Ir, zone: &str) -> Option<PathBuf> {
    let wanted = normalize_zone_name(zone);
    for index in ir.graph.node_indices() {
        if let IrNode::DnsZone {
            origin, file_path, ..
        } = &ir.graph[index]
            && *origin == wanted
        {
            return Some(file_path.clone());
        }
    }
    let mut matches: Vec<PathBuf> = request
        .snapshot
        .files
        .iter()
        .filter(|(_, entry)| {
            matches!(
                &entry.kind,
                crate::snapshot::FileKind::BindZone { origin } if *origin == wanted
            )
        })
        .map(|(rel, _)| rel.clone())
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn resolve_server_file(
    request: &SimulateRequest<'_>,
    ir: &graph::Ir,
    server_name: &str,
) -> Option<PathBuf> {
    let wanted = normalize_server_fqdn(server_name);
    let mut candidates: Vec<(usize, PathBuf)> = Vec::new();
    for index in ir.graph.node_indices() {
        if let IrNode::NginxServer {
            server_names, span, ..
        } = &ir.graph[index]
            && server_names.contains(&wanted)
            && let Ok(path) = request.registry.path(span.file_id)
        {
            candidates.push((span.file_id.0, path.to_path_buf()));
        }
    }
    candidates.sort();
    candidates.into_iter().map(|(_, rel)| rel).next()
}

fn materialize(
    snapshot: &Snapshot,
    proposed: &BTreeMap<PathBuf, String>,
) -> (Snapshot, SourceRegistry) {
    let mut after_snapshot = snapshot.clone();
    for (rel, content) in proposed {
        if let Some(entry) = after_snapshot.entry(rel) {
            let mut updated = entry.clone();
            updated.content = Some(content.clone());
            after_snapshot.upsert(updated);
        }
    }
    let mut after_registry = SourceRegistry::default();
    for (rel, entry) in after_snapshot.files.iter() {
        if entry.kind.is_parseable()
            && let Some(content) = &entry.content
        {
            after_registry.register(rel.clone(), content.clone());
        }
    }
    (after_snapshot, after_registry)
}

fn unified_diff(before: &str, after: &str, rel: &Path) -> String {
    let display = rel.to_string_lossy();
    let diff = similar::TextDiff::from_lines(before, after);
    let mut unified = diff
        .unified_diff()
        .context_radius(3)
        .header(&format!("a/{display}"), &format!("b/{display}"))
        .to_string();
    if !unified.ends_with('\n') {
        unified.push('\n');
    }
    unified
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Severity;
    use crate::snapshot::{FileEntry, classify};

    fn op_dns(name: &str) -> ChangeOp {
        ChangeOp::UpsertDnsRecord {
            zone: "lab.local.".to_owned(),
            name: name.to_owned(),
            record_type: DnsRecordType::A,
            value: "10.10.0.10".to_owned(),
            ttl: Some(300),
        }
    }

    fn op_tag(tag: &str) -> ChangeOp {
        ChangeOp::SetServiceImageTag {
            compose_file: PathBuf::from("compose.yaml"),
            service: "backend".to_owned(),
            new_tag: tag.to_owned(),
        }
    }

    #[test]
    fn validation_rejects_line_breaks() {
        let error = op_dns("api\nINJECTED").validate().unwrap_err();
        assert!(matches!(error, OpValidationError::LineBreak { .. }));
    }

    #[test]
    fn validation_rejects_structural_characters() {
        let mut op = op_dns("api");
        if let ChangeOp::UpsertDnsRecord { value, .. } = &mut op {
            *value = "10.0.0.1; # injected".to_owned();
        }
        let error = op.validate().unwrap_err();
        assert!(matches!(error, OpValidationError::ForbiddenChar { .. }));

        let op = op_dns("api{x}");
        let error = op.validate().unwrap_err();
        assert!(matches!(error, OpValidationError::ForbiddenChar { .. }));
    }

    #[test]
    fn validation_rejects_path_traversal() {
        let op = ChangeOp::SetServiceImageTag {
            compose_file: PathBuf::from("../../etc/passwd"),
            service: "backend".to_owned(),
            new_tag: "1.0".to_owned(),
        };
        assert!(matches!(
            op.validate().unwrap_err(),
            OpValidationError::PathTraversal { .. }
        ));

        let op = ChangeOp::UpsertProxyRoute {
            server_name: "a.b".to_owned(),
            path: "/".to_owned(),
            target: "http://x:1".to_owned(),
            tls_cert: Some("../../secrets/key".to_owned()),
        };
        assert!(matches!(
            op.validate().unwrap_err(),
            OpValidationError::PathTraversal { .. }
        ));
    }

    #[test]
    fn validation_rejects_absolute_paths() {
        let op = ChangeOp::SetServiceImageTag {
            compose_file: PathBuf::from("/etc/compose.yaml"),
            service: "backend".to_owned(),
            new_tag: "1.0".to_owned(),
        };
        assert!(matches!(
            op.validate().unwrap_err(),
            OpValidationError::AbsolutePath { .. }
        ));
    }

    #[test]
    fn validation_rejects_invalid_docker_tags() {
        for bad in ["bad tag", ".hidden", "-lead", ""] {
            assert!(
                matches!(
                    op_tag(bad).validate().unwrap_err(),
                    OpValidationError::InvalidDockerTag { .. }
                ),
                "tag `{bad}` should be rejected"
            );
        }
    }

    #[test]
    fn validation_rejects_out_of_range_ttl() {
        let mut op = op_dns("api");
        if let ChangeOp::UpsertDnsRecord { ttl, .. } = &mut op {
            *ttl = Some(MAX_TTL + 1);
        }
        assert!(matches!(
            op.validate().unwrap_err(),
            OpValidationError::TtlOutOfRange { .. }
        ));
    }

    #[test]
    fn validation_rejects_malformed_targets_and_values() {
        let mut op = op_dns("api");
        if let ChangeOp::UpsertDnsRecord { value, .. } = &mut op {
            *value = "not-an-ip".to_owned();
        }
        assert!(matches!(
            op.validate().unwrap_err(),
            OpValidationError::InvalidRecordValue { .. }
        ));

        let op = ChangeOp::UpsertProxyRoute {
            server_name: "a.b".to_owned(),
            path: "/".to_owned(),
            target: "ht tp://x".to_owned(),
            tls_cert: None,
        };
        assert!(matches!(
            op.validate().unwrap_err(),
            OpValidationError::InvalidProxyTarget { .. }
        ));

        let op = ChangeOp::UpsertProxyRoute {
            server_name: "a.b".to_owned(),
            path: "no-slash".to_owned(),
            target: "http://x:1".to_owned(),
            tls_cert: None,
        };
        assert!(matches!(
            op.validate().unwrap_err(),
            OpValidationError::InvalidLocationPath { .. }
        ));
    }

    #[test]
    fn validation_accepts_sound_operations() {
        op_dns("api.lab.local").validate().unwrap();
        op_tag("0.9.0").validate().unwrap();
        ChangeOp::RemoveDnsRecord {
            zone: "lab.local.".to_owned(),
            name: "api".to_owned(),
            record_type: DnsRecordType::A,
        }
        .validate()
        .unwrap();
        ChangeOp::UpsertProxyRoute {
            server_name: "api.lab.local".to_owned(),
            path: "/api".to_owned(),
            target: "http://backend:3000".to_owned(),
            tls_cert: Some("certs/lab.crt".to_owned()),
        }
        .validate()
        .unwrap();
    }

    fn mini_tree() -> (Snapshot, SourceRegistry, Vec<(FileId, FileId)>) {
        let files: &[(&str, &str)] = &[
            (
                "compose.yaml",
                "services:\n  backend:\n    image: lab/backend:0.3.1\n    networks: [labnet]\n    ports:\n      - \"127.0.0.1:3000:3000\"\n",
            ),
            (
                "bind/zones/db.lab.local",
                "$ORIGIN lab.local.\n@ IN SOA ns1.lab.local. hostmaster.lab.local. 2026010101 1 1 1 1\napi IN A 10.10.0.10\n",
            ),
            (
                "nginx/sites-enabled/api.conf",
                "server {\n    server_name api.lab.local;\n    location / { proxy_pass http://127.0.0.1:3000; }\n}\n",
            ),
            (".env", "DB_PASS=x\n"),
        ];
        let mut snapshot = Snapshot::default();
        let mut registry = SourceRegistry::default();
        for (rel, content) in files {
            let rel_path = PathBuf::from(*rel);
            let kind = classify(&rel_path, Some(content));
            registry.register(rel_path.clone(), (*content).to_owned());
            snapshot.upsert(FileEntry {
                rel_path,
                kind,
                content: Some((*content).to_owned()),
                sha256: format!("sha-of-{rel}"),
                exists: true,
            });
        }
        (snapshot, registry, Vec::new())
    }

    fn request<'a>(
        snapshot: &'a Snapshot,
        registry: &'a SourceRegistry,
        ops: Vec<ChangeOp>,
    ) -> SimulateRequest<'a> {
        SimulateRequest {
            snapshot,
            registry,
            includes: Vec::new(),
            loader_diagnostics: Vec::new(),
            ops,
            plan_id: "plan-test".to_owned(),
            created_at: "2026-12-27T00:00:00Z".to_owned(),
            root_path: PathBuf::from("."),
            today: 20261227,
        }
    }

    #[test]
    fn simulate_retag_is_applicable_with_diff_and_hashes() {
        let (snapshot, registry, _) = mini_tree();
        let plan = simulate(request(&snapshot, &registry, vec![op_tag("0.9.0")])).unwrap();
        assert_eq!(plan.status, PlanStatus::Applicable);
        assert_eq!(plan.proposed_files.len(), 1);
        assert!(
            plan.proposed_files
                .contains_key(&PathBuf::from("compose.yaml"))
        );
        assert!(
            plan.proposed_files
                .get(&PathBuf::from("compose.yaml"))
                .unwrap()
                .contains("lab/backend:0.9.0")
        );
        assert_eq!(plan.source_hashes.len(), 1);
        assert_eq!(
            plan.source_hashes
                .get(&PathBuf::from("compose.yaml"))
                .unwrap(),
            "sha-of-compose.yaml"
        );
        assert_eq!(plan.diffs.len(), 1);
        assert!(
            plan.diffs[0]
                .unified
                .contains("-    image: lab/backend:0.3.1")
        );
        assert!(
            plan.diffs[0]
                .unified
                .contains("+    image: lab/backend:0.9.0")
        );
        assert!(plan.diffs[0].unified.contains("--- a/compose.yaml"));
        assert!(
            plan.diagnostics_after
                .iter()
                .all(|d| d.severity != Severity::Error)
        );
    }

    #[test]
    fn simulate_retag_unknown_service_is_blocked_with_reason() {
        let (snapshot, registry, _) = mini_tree();
        let plan = simulate(request(
            &snapshot,
            &registry,
            vec![ChangeOp::SetServiceImageTag {
                compose_file: PathBuf::from("compose.yaml"),
                service: "ghost".to_owned(),
                new_tag: "1.0".to_owned(),
            }],
        ))
        .unwrap();
        assert_eq!(plan.status, PlanStatus::Blocked);
        assert!(plan.blocked_reason.is_some());
        assert!(plan.proposed_files.is_empty());
    }

    #[test]
    fn simulate_removing_the_resolving_record_introduces_dns_001() {
        let (snapshot, registry, _) = mini_tree();
        let plan = simulate(request(
            &snapshot,
            &registry,
            vec![ChangeOp::RemoveDnsRecord {
                zone: "lab.local.".to_owned(),
                name: "api".to_owned(),
                record_type: DnsRecordType::A,
            }],
        ))
        .unwrap();
        assert_eq!(plan.status, PlanStatus::Blocked);
        assert!(
            plan.blocked_reason
                .as_deref()
                .unwrap_or_default()
                .contains("new Error")
        );
        assert!(
            plan.diagnostics_after
                .iter()
                .any(|d| d.code.as_str() == "DNS-001")
        );
    }

    #[test]
    fn simulate_invalid_op_is_rejected_before_building() {
        let (snapshot, registry, _) = mini_tree();
        let error = simulate(request(&snapshot, &registry, vec![op_tag("bad tag")])).unwrap_err();
        match error {
            PlanError::InvalidOp { index, .. } => assert_eq!(index, 0),
        }
    }
}
