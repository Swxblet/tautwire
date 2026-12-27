//! Cross-file invariant rules (pure, no I/O): DNS-001, NET-001,
//! NET-002, TLS-001 and ENV-001. PARSE-001 comes from the adapters
//! and CFG-001 from the ops loader.

use std::collections::HashSet;
use std::path::PathBuf;

use crate::graph::Ir;
use crate::ir::{
    Diagnostic, DiagnosticCode, DiagnosticKind, DnsRecordType, EnvReference, IrNode, ProxyFailure,
    PublishedPort, RelatedRole, Severity, SuspectRecord,
};
use crate::snapshot::Snapshot;

pub fn evaluate(ir: &Ir, snapshot: &Snapshot) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    dns_001(ir, &mut out);
    net_001(ir, &mut out);
    net_002(ir, &mut out);
    tls_001(ir, snapshot, &mut out);
    env_001(ir, &mut out);
    out
}


fn dns_001(ir: &Ir, out: &mut Vec<Diagnostic>) {
    let records: Vec<&crate::ir::DnsRecord> = ir
        .graph
        .node_indices()
        .filter_map(|index| match &ir.graph[index] {
            IrNode::DnsRecord(record) => Some(record),
            _ => None,
        })
        .collect();

    for index in ir.graph.node_indices() {
        let IrNode::NginxServer {
            server_names, span, ..
        } = &ir.graph[index]
        else {
            continue;
        };
        for name in server_names {
            if name.contains('*') {
                continue;
            }
            let resolved = records.iter().any(|record| {
                record.fqdn == *name
                    && matches!(
                        record.rtype,
                        DnsRecordType::A | DnsRecordType::Aaaa | DnsRecordType::Cname
                    )
            });
            if resolved {
                continue;
            }
            let suspect = records.iter().find(|record| {
                record.missing_trailing_dot_suspect
                    && format!("{}.", record.raw_name.trim().to_ascii_lowercase()) == *name
            });
            let kind = DiagnosticKind::ServerNameWithoutRecord {
                server_name: name.clone(),
                suspect: suspect.map(|record| SuspectRecord {
                    raw_name: record.raw_name.clone(),
                    resolved_fqdn: record.fqdn.clone(),
                }),
            };
            let mut diagnostic =
                Diagnostic::new(DiagnosticCode::Dns001, Severity::Error, kind, *span);
            if let Some(record) = suspect {
                diagnostic = diagnostic.with_related(record.span, RelatedRole::SuspectRecord);
            }
            out.push(diagnostic);
        }
    }
}


fn net_001(ir: &Ir, out: &mut Vec<Diagnostic>) {
    let upstreams: HashSet<String> = ir
        .graph
        .node_indices()
        .filter_map(|index| match &ir.graph[index] {
            IrNode::NginxUpstream { name, .. } => Some(name.to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    let services: HashSet<String> = ir
        .graph
        .node_indices()
        .filter_map(|index| match &ir.graph[index] {
            IrNode::ComposeService { name, .. } => Some(name.to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    let published: Vec<&PublishedPort> = ir
        .graph
        .node_indices()
        .filter_map(|index| match &ir.graph[index] {
            IrNode::PublishedPort(port) => Some(port),
            _ => None,
        })
        .collect();
    let listens: Vec<&crate::ir::ListenSpec> = ir
        .graph
        .node_indices()
        .filter_map(|index| match &ir.graph[index] {
            IrNode::NginxServer { listens, .. } => Some(listens),
            _ => None,
        })
        .flatten()
        .collect();

    for index in ir.graph.node_indices() {
        let IrNode::NginxLocation {
            proxy_pass: Some(target),
            span,
            ..
        } = &ir.graph[index]
        else {
            continue;
        };
        let host = target.host.to_ascii_lowercase();
        let default_port = if target.scheme.eq_ignore_ascii_case("https") {
            443
        } else {
            80
        };
        let port = target.port.unwrap_or(default_port);

        let failure = if upstreams.contains(&host) {
            None
        } else if services.contains(&host) {
            let has_published = published
                .iter()
                .any(|candidate| candidate.service.to_ascii_lowercase() == host);
            if has_published {
                None
            } else {
                Some(ProxyFailure::ServiceWithoutPublishedPort {
                    service: target.host.clone(),
                })
            }
        } else if is_host_literal(&host) {
            let loopback_target = is_loopback(&host);
            let docker_ok = published.iter().any(|candidate| {
                candidate.host_port == port
                    && binding_compatible(candidate.host_ip.as_deref(), loopback_target)
            });
            let nginx_ok = listens.iter().any(|listen| {
                listen.port == port
                    && binding_compatible(
                        listen
                            .addr
                            .as_deref()
                            .map(|addr| addr.trim_start_matches("[").trim_end_matches("]")),
                        loopback_target,
                    )
            });
            if docker_ok || nginx_ok {
                None
            } else {
                Some(ProxyFailure::NoListenerOnPort { port })
            }
        } else {
            None
        };

        if let Some(reason) = failure {
            out.push(Diagnostic::new(
                DiagnosticCode::Net001,
                Severity::Error,
                DiagnosticKind::UnreachableProxyTarget {
                    target: target.raw.clone(),
                    reason,
                },
                *span,
            ));
        }
    }
}

fn is_host_literal(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().is_ok()
        || host
            .trim_start_matches("[")
            .trim_end_matches("]")
            .parse::<std::net::IpAddr>()
            .is_ok()
}

fn is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|addr| addr.is_loopback())
        .unwrap_or(false)
}

fn binding_compatible(binding: Option<&str>, loopback_target: bool) -> bool {
    match binding {
        None => true,
        Some(addr) => {
            if !loopback_target {
                return true;
            }
            matches!(addr, "127.0.0.1" | "::1" | "localhost" | "*")
        }
    }
}


fn net_002(ir: &Ir, out: &mut Vec<Diagnostic>) {
    for index in ir.graph.node_indices() {
        let IrNode::PublishedPort(port) = &ir.graph[index] else {
            continue;
        };
        let all_interfaces = match port.host_ip.as_deref() {
            None => true,
            Some(ip) => ip == "0.0.0.0" || ip == "::" || ip == "*",
        };
        if all_interfaces && port.host_port != 80 && port.host_port != 443 {
            out.push(Diagnostic::new(
                DiagnosticCode::Net002,
                Severity::Warning,
                DiagnosticKind::PortExposedOnAllInterfaces {
                    service: port.service.clone(),
                    host_port: port.host_port,
                },
                port.span,
            ));
        }
    }
}


fn tls_001(ir: &Ir, snapshot: &Snapshot, out: &mut Vec<Diagnostic>) {
    for index in ir.graph.node_indices() {
        let IrNode::TlsCertPath { path, kind, span } = &ir.graph[index] else {
            continue;
        };
        let rel = PathBuf::from(path);
        if !snapshot.exists(&rel) {
            out.push(Diagnostic::new(
                DiagnosticCode::Tls001,
                Severity::Error,
                DiagnosticKind::MissingTlsAsset {
                    path: path.clone(),
                    kind: *kind,
                },
                *span,
            ));
        }
    }
}


fn env_001(ir: &Ir, out: &mut Vec<Diagnostic>) {
    let defined: HashSet<String> = ir
        .graph
        .node_indices()
        .filter_map(|index| match &ir.graph[index] {
            IrNode::EnvVar(var) => Some(var.name.clone()),
            _ => None,
        })
        .collect();

    for index in ir.graph.node_indices() {
        let IrNode::EnvReference(reference) = &ir.graph[index] else {
            continue;
        };
        check_env_reference(reference, &defined, out);
    }
}

pub fn check_env_reference(
    reference: &EnvReference,
    defined: &HashSet<String>,
    out: &mut Vec<Diagnostic>,
) {
    if reference.has_default || defined.contains(&reference.name) {
        return;
    }
    let severity = if reference.error_modifier {
        Severity::Error
    } else {
        Severity::Warning
    };
    out.push(Diagnostic::new(
        DiagnosticCode::Env001,
        severity,
        DiagnosticKind::UndefinedEnvReference {
            var: reference.name.clone(),
            service: reference.used_by_service.clone(),
            error_modifier: reference.error_modifier,
        },
        reference.span,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{
        DnsRecord, FileId, IrEdge, ListenSpec, NetworkScope, ProxyTarget, Span, TlsPathKind,
    };
    use petgraph::graph::DiGraph;
    use std::collections::BTreeSet;

    fn sp() -> Span {
        Span::new(FileId(0), 0, 1, 1)
    }

    fn dns_record(fqdn: &str, rtype: DnsRecordType, suspect_raw: Option<&str>) -> IrNode {
        IrNode::DnsRecord(DnsRecord {
            zone_origin: "lab.local.".to_owned(),
            raw_name: suspect_raw.unwrap_or("x").to_owned(),
            fqdn: fqdn.to_owned(),
            rtype,
            value: "10.10.0.10".to_owned(),
            ttl: None,
            missing_trailing_dot_suspect: suspect_raw.is_some(),
            span: sp(),
        })
    }

    fn server(names: &[&str]) -> IrNode {
        IrNode::NginxServer {
            server_names: names.iter().map(|n| format!("{n}.")).collect(),
            listens: Vec::new(),
            is_default: false,
            scope: NetworkScope::Host,
            span: sp(),
        }
    }

    fn location(host: &str, port: Option<u16>) -> IrNode {
        IrNode::NginxLocation {
            path: "/".to_owned(),
            server_names: Vec::new(),
            proxy_pass: Some(ProxyTarget {
                scheme: "http".to_owned(),
                host: host.to_owned(),
                port,
                raw: format!("{host}:{}", port.map(|p| p.to_string()).unwrap_or_default()),
                span: sp(),
            }),
            span: sp(),
        }
    }

    fn service(name: &str) -> IrNode {
        IrNode::ComposeService {
            compose_file: "compose.yaml".into(),
            name: name.to_owned(),
            image: None,
            image_span: None,
            networks: Vec::new(),
            span: sp(),
        }
    }

    fn port(service: &str, host_ip: Option<&str>, host_port: u16) -> IrNode {
        IrNode::PublishedPort(PublishedPort {
            service: service.to_owned(),
            host_ip: host_ip.map(str::to_owned),
            host_port,
            container_port: host_port,
            protocol: "tcp".to_owned(),
            span: sp(),
        })
    }

    fn ir(nodes: Vec<IrNode>) -> Ir {
        let mut graph: DiGraph<IrNode, IrEdge> = DiGraph::new();
        for node in nodes {
            graph.add_node(node);
        }
        Ir {
            graph,
            file_includes: Vec::new(),
        }
    }

    fn snapshot_with(paths: &[&str]) -> Snapshot {
        let mut snapshot = Snapshot::default();
        for path in paths {
            snapshot.existing_paths.insert(PathBuf::from(path));
        }
        snapshot
    }


    #[test]
    fn dns_001_resolved_by_a_record_is_silent() {
        let ir = ir(vec![
            server(&["api"]),
            dns_record("api.", DnsRecordType::A, None),
        ]);
        let out = evaluate(&ir, &Snapshot::default());
        assert!(out.is_empty(), "unexpected: {out:?}");
    }

    #[test]
    fn dns_001_missing_record_is_error_with_suspect_relation() {
        let ir = ir(vec![
            server(&["api.lab.local"]),
            dns_record(
                "api.lab.local.lab.local.",
                DnsRecordType::A,
                Some("api.lab.local"),
            ),
        ]);
        let out = evaluate(&ir, &Snapshot::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].code.as_str(), "DNS-001");
        assert_eq!(out[0].severity, Severity::Error);
        assert_eq!(out[0].related_spans.len(), 1);
        match &out[0].kind {
            DiagnosticKind::ServerNameWithoutRecord {
                server_name,
                suspect,
                ..
            } => {
                assert_eq!(server_name, "api.lab.local.");
                let suspect = suspect.as_ref().unwrap();
                assert_eq!(suspect.raw_name, "api.lab.local");
                assert_eq!(suspect.resolved_fqdn, "api.lab.local.lab.local.");
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }

    #[test]
    fn dns_001_txt_record_does_not_resolve_http_names() {
        let ir = ir(vec![
            server(&["api"]),
            dns_record("api.lab.local.", DnsRecordType::Txt, None),
        ]);
        let out = evaluate(&ir, &Snapshot::default());
        assert_eq!(out.len(), 1, "TXT does not satisfy DNS-001");
    }

    #[test]
    fn dns_001_wildcards_and_default_servers_are_skipped() {
        let mut wildcard_server = server(&["api"]);
        if let IrNode::NginxServer { server_names, .. } = &mut wildcard_server {
            server_names.push("*.wild.example.".to_owned());
        }
        let ir = ir(vec![
            wildcard_server,
            dns_record("api.", DnsRecordType::A, None),
        ]);
        let out = evaluate(&ir, &Snapshot::default());
        assert!(out.is_empty());
    }


    #[test]
    fn net_001_existing_upstream_is_silent() {
        let ir = ir(vec![
            location("backend", None),
            IrNode::NginxUpstream {
                name: "backend".to_owned(),
                servers: Vec::new(),
                span: sp(),
            },
        ]);
        assert!(evaluate(&ir, &Snapshot::default()).is_empty());
    }

    #[test]
    fn net_001_docker_service_without_published_port() {
        let ir = ir(vec![location("backend", Some(3000)), service("backend")]);
        let out = evaluate(&ir, &Snapshot::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].code.as_str(), "NET-001");
        match &out[0].kind {
            DiagnosticKind::UnreachableProxyTarget { reason, .. } => {
                assert!(matches!(
                    reason,
                    ProxyFailure::ServiceWithoutPublishedPort { .. }
                ));
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }

    #[test]
    fn net_001_docker_service_with_published_port_is_silent() {
        let ir = ir(vec![
            location("backend", Some(3000)),
            service("backend"),
            port("backend", None, 3000),
        ]);
        let out = evaluate(&ir, &Snapshot::default());
        assert!(
            out.iter().all(|d| d.code.as_str() != "NET-001"),
            "unexpected NET-001: {out:?}"
        );
    }

    #[test]
    fn net_001_localhost_without_listener_is_error() {
        let ir = ir(vec![location("127.0.0.1", Some(3000))]);
        let out = evaluate(&ir, &Snapshot::default());
        assert_eq!(out.len(), 1);
        match &out[0].kind {
            DiagnosticKind::UnreachableProxyTarget { reason, .. } => {
                assert!(matches!(
                    reason,
                    ProxyFailure::NoListenerOnPort { port: 3000 }
                ));
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }

    #[test]
    fn net_001_localhost_with_published_port_is_silent() {
        let ir = ir(vec![
            location("127.0.0.1", Some(3000)),
            port("web", Some("127.0.0.1"), 3000),
        ]);
        assert!(evaluate(&ir, &Snapshot::default()).is_empty());
    }

    #[test]
    fn net_001_external_hostname_is_not_verifiable() {
        let ir = ir(vec![location("external.example", None)]);
        assert!(evaluate(&ir, &Snapshot::default()).is_empty());
    }


    #[test]
    fn net_002_all_interfaces_warns_but_80_443_exempt() {
        let ir = ir(vec![
            port("web", None, 3000),
            port("proxy", None, 80),
            port("proxy", None, 443),
            port("api", Some("127.0.0.1"), 5000),
        ]);
        let out = evaluate(&ir, &Snapshot::default());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].code.as_str(), "NET-002");
        assert_eq!(out[0].severity, Severity::Warning);
    }


    #[test]
    fn tls_001_missing_asset_is_error() {
        let ir = ir(vec![IrNode::TlsCertPath {
            path: "nginx/certs/missing.crt".to_owned(),
            kind: TlsPathKind::Cert,
            span: sp(),
        }]);
        let snapshot = snapshot_with(&["nginx/certs/present.crt"]);
        let out = evaluate(&ir, &snapshot);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].code.as_str(), "TLS-001");
    }

    #[test]
    fn tls_001_present_asset_is_silent() {
        let ir = ir(vec![IrNode::TlsCertPath {
            path: "nginx/certs/present.crt".to_owned(),
            kind: TlsPathKind::Cert,
            span: sp(),
        }]);
        let snapshot = snapshot_with(&["nginx/certs/present.crt"]);
        assert!(evaluate(&ir, &snapshot).is_empty());
    }


    #[test]
    fn env_001_undefined_without_default_warns() {
        let mut out = Vec::new();
        check_env_reference(
            &EnvReference {
                name: "DB_PASS".to_owned(),
                has_default: false,
                error_modifier: false,
                used_by_service: "backend".to_owned(),
                span: sp(),
            },
            &HashSet::new(),
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, Severity::Warning);
    }

    #[test]
    fn env_001_error_modifier_escalates_to_error() {
        let mut out = Vec::new();
        check_env_reference(
            &EnvReference {
                name: "DB_PASS".to_owned(),
                has_default: false,
                error_modifier: true,
                used_by_service: "backend".to_owned(),
                span: sp(),
            },
            &HashSet::new(),
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, Severity::Error);
    }

    #[test]
    fn env_001_defined_or_defaulted_are_silent() {
        let mut out = Vec::new();
        let defined: HashSet<String> = ["DB_PASS".to_owned()].into_iter().collect();
        check_env_reference(
            &EnvReference {
                name: "DB_PASS".to_owned(),
                has_default: false,
                error_modifier: false,
                used_by_service: "backend".to_owned(),
                span: sp(),
            },
            &defined,
            &mut out,
        );
        check_env_reference(
            &EnvReference {
                name: "OTHER".to_owned(),
                has_default: true,
                error_modifier: false,
                used_by_service: "backend".to_owned(),
                span: sp(),
            },
            &defined,
            &mut out,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn synthetic_types_remain_usable() {
        let listen = ListenSpec {
            raw: "443 ssl".to_owned(),
            addr: None,
            port: 443,
            default_server: false,
            span: sp(),
        };
        assert_eq!(listen.port, 443);
        let snapshot = Snapshot::default();
        assert!(snapshot.existing_paths.is_empty());
        assert_eq!(BTreeSet::<PathBuf>::new().len(), 0);
    }
}
