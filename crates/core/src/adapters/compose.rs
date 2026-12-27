//! Compose adapter over serde-saphyr with partial structs of our own:
//! a strict pass with byte-exact spans, then an untagged-tolerant
//! fallback for map forms (block-level spans).

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_saphyr::{Spanned, from_str};

use crate::adapters::AdapterOutput;
use crate::ir::{
    Diagnostic, DiagnosticCode, DiagnosticKind, EnvReference, EnvVar, FileId, IrEdge, IrNode,
    ParserKind, PublishedPort, Severity, Span,
};

pub fn parse_compose(file_id: FileId, rel_path: &Path, content: &str) -> AdapterOutput {
    let mut out = AdapterOutput::new();

    let extraction = match from_str::<StrictCompose>(content) {
        Ok(strict) => extract_strict(file_id, content, &strict),
        Err(_) => match from_str::<TolerantCompose>(content) {
            Ok(tolerant) => extract_tolerant(file_id, content, &tolerant),
            Err(error) => {
                out.diagnostics.push(parse_error(file_id, content, &error));
                return out;
            }
        },
    };

    for (network_name, span) in &extraction.networks {
        out.push_node(IrNode::DockerNetwork {
            name: network_name.clone(),
            span: *span,
        });
    }

    for service in &extraction.services {
        let service_index = out.push_node(IrNode::ComposeService {
            compose_file: rel_path.to_path_buf(),
            name: service.name.clone(),
            image: service.image.as_ref().map(|(value, _)| value.clone()),
            image_span: service.image.as_ref().map(|(_, span)| *span),
            networks: service.networks.clone(),
            span: service.span,
        });

        for (raw_port, span) in &service.ports {
            if let Some(parts) = parse_published_port(raw_port) {
                out.push_node(IrNode::PublishedPort(PublishedPort {
                    service: service.name.clone(),
                    host_ip: parts.host_ip,
                    host_port: parts.host_port,
                    container_port: parts.container_port,
                    protocol: parts.protocol,
                    span: *span,
                }));
                let port_index = out.nodes.len() - 1;
                out.push_edge(service_index, port_index, IrEdge::PublishesPort);
            }
        }

        for (raw_entry, span) in &service.environment {
            handle_environment_entry(&mut out, &service.name, rel_path, raw_entry, *span);
        }

    }
    out
}

fn handle_environment_entry(
    out: &mut AdapterOutput,
    service: &str,
    rel_path: &Path,
    raw_entry: &str,
    span: Span,
) {
    let (key, value) = match raw_entry.split_once('=') {
        Some((key, value)) => (key, Some(value)),
        None => (raw_entry, None),
    };
    let key = key.trim();
    if key.is_empty() || !key.bytes().all(is_env_key_byte) {
        return;
    }

    let value = value.unwrap_or_default();
    let refs = scan_interpolations(value);

    if refs.is_empty() {
        let var_index = out.push_node(IrNode::EnvVar(EnvVar {
            name: key.to_owned(),
            defined_in: rel_path.to_path_buf(),
            has_value: !value.trim().is_empty(),
            span,
        }));
        let _ = var_index;
        return;
    }

    let value_offset = raw_entry.find('=').map(|eq| eq + 1).unwrap_or(0);

    for reference in refs {
        let ref_span = Span::new(
            span.file_id,
            span.byte_start + value_offset + reference.byte_offset,
            span.byte_start + value_offset + reference.byte_offset + reference.byte_len,
            span.line,
        );
        out.push_node(IrNode::EnvReference(EnvReference {
            name: reference.name,
            has_default: reference.has_default,
            error_modifier: reference.error_modifier,
            used_by_service: service.to_owned(),
            span: ref_span,
        }));
    }
}


#[derive(Deserialize)]
struct StrictCompose {
    #[serde(default)]
    services: BTreeMap<String, Spanned<StrictService>>,
    #[serde(default)]
    networks: BTreeMap<String, Option<Spanned<NetworkSpec>>>,
}

#[derive(Deserialize, Default)]
struct StrictService {
    image: Option<Spanned<String>>,
    #[serde(default)]
    ports: Vec<Spanned<String>>,
    #[serde(default)]
    networks: Vec<Spanned<String>>,
    #[serde(default)]
    environment: Vec<Spanned<String>>,
}


#[derive(Deserialize)]
struct TolerantCompose {
    #[serde(default)]
    services: BTreeMap<String, Spanned<TolerantService>>,
    #[serde(default)]
    networks: BTreeMap<String, Option<Spanned<NetworkSpec>>>,
}

#[derive(Deserialize, Default)]
struct TolerantService {
    image: Option<Spanned<String>>,
    #[serde(default)]
    ports: Vec<Spanned<PortSpec>>,
    #[serde(default)]
    networks: Option<Spanned<NetworkRefs>>,
    #[serde(default)]
    environment: Option<Spanned<EnvSpec>>,
}

#[derive(Deserialize, Default)]
struct NetworkSpec {}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortSpec {
    Short(String),
    Long(IgnoredAny),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum NetworkRefs {
    List(Vec<String>),
    Map(BTreeMap<String, IgnoredAny>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum EnvSpec {
    List(Vec<String>),
    Map(BTreeMap<String, String>),
}


struct ComposeExtract {
    services: Vec<ServiceExtract>,
    networks: Vec<(String, Span)>,
}

struct ServiceExtract {
    name: String,
    span: Span,
    image: Option<(String, Span)>,
    ports: Vec<(String, Span)>,
    networks: Vec<String>,
    environment: Vec<(String, Span)>,
}

fn extract_strict(file_id: FileId, content: &str, compose: &StrictCompose) -> ComposeExtract {
    let services = compose
        .services
        .iter()
        .map(|(name, spanned)| {
            let span = spanned_span(file_id, content, spanned);
            let service = &spanned.value;
            ServiceExtract {
                name: name.clone(),
                span,
                image: service
                    .image
                    .as_ref()
                    .map(|v| (v.value.clone(), spanned_span(file_id, content, v))),
                ports: service
                    .ports
                    .iter()
                    .map(|v| (v.value.clone(), spanned_span(file_id, content, v)))
                    .collect(),
                networks: service.networks.iter().map(|v| v.value.clone()).collect(),
                environment: service
                    .environment
                    .iter()
                    .map(|v| (v.value.clone(), spanned_span(file_id, content, v)))
                    .collect(),
            }
        })
        .collect();
    let networks = compose
        .networks
        .iter()
        .filter_map(|(name, spec)| {
            spec.as_ref()
                .map(|spec| (name.clone(), spanned_span(file_id, content, spec)))
        })
        .collect();
    ComposeExtract { services, networks }
}

fn extract_tolerant(file_id: FileId, content: &str, compose: &TolerantCompose) -> ComposeExtract {
    let services = compose
        .services
        .iter()
        .map(|(name, spanned)| {
            let service_span = spanned_span(file_id, content, spanned);
            let service = &spanned.value;
            let env_block_span = service
                .environment
                .as_ref()
                .map(|env| spanned_span(file_id, content, env));
            let environment = match &service.environment {
                Some(env) => match &env.value {
                    EnvSpec::List(entries) => entries
                        .iter()
                        .map(|entry| {
                            (
                                entry.clone(),
                                env_block_span.unwrap_or_else(|| Span::new(file_id, 0, 1, 1)),
                            )
                        })
                        .collect(),
                    EnvSpec::Map(map) => map
                        .iter()
                        .map(|(key, value)| {
                            (
                                format!("{key}={value}"),
                                env_block_span.unwrap_or_else(|| Span::new(file_id, 0, 1, 1)),
                            )
                        })
                        .collect(),
                },
                None => Vec::new(),
            };
            let ports = service
                .ports
                .iter()
                .filter_map(|port| match &port.value {
                    PortSpec::Short(raw) => {
                        Some((raw.clone(), spanned_span(file_id, content, port)))
                    }
                    PortSpec::Long(_) => None,
                })
                .collect();
            let networks = match &service.networks {
                Some(refs) => match &refs.value {
                    NetworkRefs::List(names) => names.clone(),
                    NetworkRefs::Map(map) => map.keys().cloned().collect(),
                },
                None => Vec::new(),
            };
            ServiceExtract {
                name: name.clone(),
                span: service_span,
                image: service
                    .image
                    .as_ref()
                    .map(|v| (v.value.clone(), spanned_span(file_id, content, v))),
                ports,
                networks,
                environment,
            }
        })
        .collect();
    let networks = compose
        .networks
        .iter()
        .filter_map(|(name, spec)| {
            spec.as_ref()
                .map(|spec| (name.clone(), spanned_span(file_id, content, spec)))
        })
        .collect();
    ComposeExtract { services, networks }
}

fn spanned_span<T>(file_id: FileId, content: &str, spanned: &Spanned<T>) -> Span {
    let referenced = &spanned.referenced;
    let line = referenced.line().max(1) as usize;
    let column = referenced.column().max(1) as usize;
    let span = referenced.span();
    if let (Some(offset), Some(len)) = (span.byte_offset(), span.byte_len()) {
        let start = (offset as usize).min(content.len());
        let end = ((offset + len) as usize).min(content.len()).max(start);
        return Span::new(file_id, start, end, line).with_col(column);
    }
    Span::for_line(file_id, content, line)
        .unwrap_or_else(|| Span::new(file_id, 0, 1, line))
        .with_col(column)
}


struct InterpRef {
    name: String,
    has_default: bool,
    error_modifier: bool,
    byte_offset: usize,
    byte_len: usize,
}

fn scan_interpolations(value: &str) -> Vec<InterpRef> {
    let bytes = value.as_bytes();
    let mut refs = Vec::new();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] != b'$' {
            idx += 1;
            continue;
        }
        if idx + 1 < bytes.len() && bytes[idx + 1] == b'$' {
            idx += 2;
            continue;
        }
        if idx + 1 < bytes.len() && bytes[idx + 1] == b'{' {
            let rest = &value[idx + 2..];
            if let Some(close) = rest.find('}') {
                let inner = &rest[..close];
                if let Some(reference) = parse_braced_reference(inner) {
                    refs.push(InterpRef {
                        name: reference.name,
                        has_default: reference.has_default,
                        error_modifier: reference.error_modifier,
                        byte_offset: idx,
                        byte_len: 2 + close + 1,
                    });
                }
                idx += 2 + close + 1;
                continue;
            }
        }
        let mut end = idx + 1;
        while end < bytes.len() && is_env_key_byte(bytes[end]) {
            end += 1;
        }
        if end > idx + 1 {
            refs.push(InterpRef {
                name: value[idx + 1..end].to_owned(),
                has_default: false,
                error_modifier: false,
                byte_offset: idx,
                byte_len: end - idx,
            });
            idx = end;
        } else {
            idx += 1;
        }
    }
    refs
}

struct BracedRef {
    name: String,
    has_default: bool,
    error_modifier: bool,
}

fn parse_braced_reference(inner: &str) -> Option<BracedRef> {
    if let Some(colon) = inner.find(':') {
        let name = &inner[..colon];
        if !valid_env_name(name) {
            return None;
        }
        let after = &inner[colon + 1..];
        if after.starts_with('-') {
            return Some(BracedRef {
                name: name.trim().to_owned(),
                has_default: true,
                error_modifier: false,
            });
        }
        if after.starts_with('?') {
            return Some(BracedRef {
                name: name.trim().to_owned(),
                has_default: false,
                error_modifier: true,
            });
        }
        return None;
    }
    if let Some(dash) = inner.find('-') {
        let name = &inner[..dash];
        if valid_env_name(name) {
            return Some(BracedRef {
                name: name.trim().to_owned(),
                has_default: true,
                error_modifier: false,
            });
        }
        return None;
    }
    if let Some(mark) = inner.find('?') {
        let name = &inner[..mark];
        if valid_env_name(name) {
            return Some(BracedRef {
                name: name.trim().to_owned(),
                has_default: false,
                error_modifier: true,
            });
        }
        return None;
    }
    if valid_env_name(inner) {
        return Some(BracedRef {
            name: inner.trim().to_owned(),
            has_default: false,
            error_modifier: false,
        });
    }
    None
}

fn valid_env_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty() && trimmed.bytes().all(is_env_key_byte)
}

fn is_env_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}


struct PortParts {
    host_ip: Option<String>,
    host_port: u16,
    container_port: u16,
    protocol: String,
}

fn parse_published_port(raw: &str) -> Option<PortParts> {
    let (spec, protocol) = match raw.split_once('/') {
        Some((spec, protocol)) => (spec.trim(), protocol.trim().to_ascii_lowercase()),
        None => (raw.trim(), "tcp".to_owned()),
    };

    if let Some(rest) = spec.strip_prefix('[') {
        let close = rest.find(']')?;
        let ip = rest[..close].to_owned();
        let after = &rest[close + 1..];
        let mut parts = after.split(':').filter(|part| !part.is_empty());
        let host_port = parts.next()?.parse::<u16>().ok()?;
        let container_port = parts.next()?.parse::<u16>().ok()?;
        return Some(PortParts {
            host_ip: Some(ip),
            host_port,
            container_port,
            protocol,
        });
    }

    let segments: Vec<&str> = spec.split(':').collect();
    match segments.len() {
        3 => Some(PortParts {
            host_ip: Some(segments[0].to_owned()),
            host_port: segments[1].parse().ok()?,
            container_port: segments[2].parse().ok()?,
            protocol,
        }),
        2 => Some(PortParts {
            host_ip: None,
            host_port: segments[0].parse().ok()?,
            container_port: segments[1].parse().ok()?,
            protocol,
        }),
        1 => {
            let port = segments[0].parse::<u16>().ok()?;
            Some(PortParts {
                host_ip: None,
                host_port: port,
                container_port: port,
                protocol,
            })
        }
        _ => None,
    }
}


fn parse_error(file_id: FileId, content: &str, error: &serde_saphyr::Error) -> Diagnostic {
    let span = match error.location() {
        Some(location) => {
            let line = location.line().max(1) as usize;
            let column = location.column().max(1) as usize;
            let byte = location
                .span()
                .byte_offset()
                .map(|offset| offset as usize)
                .unwrap_or(0);
            Span::new(
                file_id,
                byte.min(content.len()),
                (byte + 1).min(content.len()),
                line,
            )
            .with_col(column)
        }
        None => Span::for_line(file_id, content, 1).unwrap_or_else(|| Span::new(file_id, 0, 1, 1)),
    };
    Diagnostic::new(
        DiagnosticCode::Parse001,
        Severity::Error,
        DiagnosticKind::Syntax {
            parser: ParserKind::Compose,
            message: error.to_string(),
        },
        span,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMPOSE: &str = "services:\n  backend:\n    image: lab/backend:0.3.1\n    ports:\n      - \"127.0.0.1:3000:3000\"\n    environment:\n      - DB_HOST=${DB_HOST:-db.lab.local}\n      - DB_PASS=${DB_PASS}\n      - LITERAL=yes\n";

    #[test]
    fn interpolation_scanner_handles_all_forms() {
        let refs = scan_interpolations("${A} ${B:-def} ${C-def} ${D:?msg} $E $$nope");
        assert_eq!(refs.len(), 5);
        assert_eq!(refs[0].name, "A");
        assert!(!refs[0].has_default && !refs[0].error_modifier);
        assert_eq!(refs[1].name, "B");
        assert!(refs[1].has_default);
        assert_eq!(refs[2].name, "C");
        assert!(refs[2].has_default);
        assert_eq!(refs[3].name, "D");
        assert!(refs[3].error_modifier);
        assert_eq!(refs[4].name, "E");
        assert_eq!(
            &"${A} ${B:-def} ${C-def} ${D:?msg} $E $$nope"
                [refs[1].byte_offset..refs[1].byte_offset + refs[1].byte_len],
            "${B:-def}"
        );
    }

    #[test]
    fn port_parsing_variants() {
        let port = parse_published_port("0.0.0.0:3000:3000").unwrap();
        assert_eq!(port.host_ip.as_deref(), Some("0.0.0.0"));
        assert_eq!(port.host_port, 3000);
        assert_eq!(port.container_port, 3000);
        assert_eq!(port.protocol, "tcp");

        let port = parse_published_port("3000:3000").unwrap();
        assert!(port.host_ip.is_none());

        let port = parse_published_port("53:53/udp").unwrap();
        assert_eq!(port.protocol, "udp");

        let port = parse_published_port("[::]:443:8443").unwrap();
        assert_eq!(port.host_ip.as_deref(), Some("::"));
        assert_eq!(port.host_port, 443);
        assert_eq!(port.container_port, 8443);
    }

    #[test]
    fn strict_compose_extracts_services_with_spans() {
        let out = parse_compose(FileId(0), Path::new("compose.yaml"), COMPOSE);
        let services = out
            .nodes
            .iter()
            .filter(|n| matches!(n, IrNode::ComposeService { .. }))
            .count();
        assert_eq!(services, 1);

        let image_span = out
            .nodes
            .iter()
            .find_map(|n| match n {
                IrNode::ComposeService { image_span, .. } => *image_span,
                _ => None,
            })
            .unwrap();
        assert_eq!(image_span.line, 3);
        assert_eq!(
            &COMPOSE[image_span.byte_start..image_span.byte_end],
            "lab/backend:0.3.1"
        );

        let references: Vec<&EnvReference> = out
            .nodes
            .iter()
            .filter_map(|n| match n {
                IrNode::EnvReference(reference) => Some(reference),
                _ => None,
            })
            .collect();
        assert_eq!(references.len(), 2);
        assert_eq!(references[0].name, "DB_HOST");
        assert!(references[0].has_default);
        assert_eq!(references[1].name, "DB_PASS");
        assert!(!references[1].has_default);
        assert_eq!(references[1].used_by_service, "backend");
        let span = references[1].span;
        assert_eq!(&COMPOSE[span.byte_start..span.byte_end], "${DB_PASS}");

        let literal: Vec<&EnvVar> = out
            .nodes
            .iter()
            .filter_map(|n| match n {
                IrNode::EnvVar(var) => Some(var),
                _ => None,
            })
            .collect();
        assert_eq!(literal.len(), 1);
        assert_eq!(literal[0].name, "LITERAL");
        assert!(literal[0].has_value);
        assert_eq!(literal[0].defined_in, Path::new("compose.yaml"));
    }

    #[test]
    fn map_form_environment_falls_back_to_tolerant_pass() {
        let compose =
            "services:\n  web:\n    image: lab/web:1.0\n    environment:\n      KEY: ${MISSING}\n";
        let out = parse_compose(FileId(0), Path::new("compose.yaml"), compose);
        assert!(out.diagnostics.is_empty(), "map form is valid compose");
        let references: Vec<&EnvReference> = out
            .nodes
            .iter()
            .filter_map(|n| match n {
                IrNode::EnvReference(reference) => Some(reference),
                _ => None,
            })
            .collect();
        assert_eq!(references.len(), 1);
        assert_eq!(references[0].name, "MISSING");
    }

    #[test]
    fn broken_yaml_becomes_parse_001() {
        let out = parse_compose(
            FileId(0),
            Path::new("compose.yaml"),
            "services: [unclosed\n",
        );
        assert_eq!(out.diagnostics.len(), 1);
        assert_eq!(out.diagnostics[0].code.as_str(), "PARSE-001");
    }
}
