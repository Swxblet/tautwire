//! Topology graph assembly: intra-file edges from the adapters plus
//! cross-file joins, and DOT/JSON/text exports.

use std::collections::HashMap;
use std::path::PathBuf;

use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use serde_json::json;

use crate::adapters::AdapterOutput;
use crate::error::{CoreError, CoreResult};
use crate::ir::{DnsRecordType, FileId, IrEdge, IrNode, SourceRegistry, Span};

#[derive(Debug, Clone)]
pub struct Ir {
    pub graph: DiGraph<IrNode, IrEdge>,
    pub file_includes: Vec<(FileId, FileId)>,
}

struct JoinIndex {
    records_by_fqdn: HashMap<String, Vec<NodeIndex>>,
    records_by_file: HashMap<FileId, Vec<NodeIndex>>,
    services_by_name: HashMap<String, Vec<NodeIndex>>,
    upstreams_by_name: HashMap<String, Vec<NodeIndex>>,
    networks_by_name: HashMap<String, Vec<NodeIndex>>,
    envvars_by_name: HashMap<String, Vec<NodeIndex>>,
    literal_envvars: Vec<(String, NodeIndex)>,
}

impl JoinIndex {
    fn build(graph: &DiGraph<IrNode, IrEdge>) -> Self {
        let mut index = Self {
            records_by_fqdn: HashMap::new(),
            records_by_file: HashMap::new(),
            services_by_name: HashMap::new(),
            upstreams_by_name: HashMap::new(),
            networks_by_name: HashMap::new(),
            envvars_by_name: HashMap::new(),
            literal_envvars: Vec::new(),
        };
        for node_index in graph.node_indices() {
            match &graph[node_index] {
                IrNode::DnsRecord(record) => {
                    index
                        .records_by_fqdn
                        .entry(record.fqdn.clone())
                        .or_default()
                        .push(node_index);
                    index
                        .records_by_file
                        .entry(record.span.file_id)
                        .or_default()
                        .push(node_index);
                }
                IrNode::ComposeService { name, .. } => {
                    index
                        .services_by_name
                        .entry(name.to_ascii_lowercase())
                        .or_default()
                        .push(node_index);
                }
                IrNode::NginxUpstream { name, .. } => {
                    index
                        .upstreams_by_name
                        .entry(name.to_ascii_lowercase())
                        .or_default()
                        .push(node_index);
                }
                IrNode::DockerNetwork { name, .. } => {
                    index
                        .networks_by_name
                        .entry(name.to_ascii_lowercase())
                        .or_default()
                        .push(node_index);
                }
                IrNode::EnvVar(var) => {
                    index
                        .envvars_by_name
                        .entry(var.name.clone())
                        .or_default()
                        .push(node_index);
                    index
                        .literal_envvars
                        .push((var.defined_in.to_string_lossy().into_owned(), node_index));
                }
                _ => {}
            }
        }
        index
    }
}

pub fn build_ir(
    registry: &SourceRegistry,
    outputs: Vec<(FileId, AdapterOutput)>,
    file_includes: Vec<(FileId, FileId)>,
) -> Ir {
    let mut graph: DiGraph<IrNode, IrEdge> = DiGraph::new();

    let mut mappings: Vec<Vec<NodeIndex>> = Vec::with_capacity(outputs.len());
    for (_, output) in &outputs {
        let mapping: Vec<NodeIndex> = output
            .nodes
            .iter()
            .map(|node| graph.add_node(node.clone()))
            .collect();
        mappings.push(mapping);
    }

    for ((_, output), mapping) in outputs.iter().zip(&mappings) {
        for (from, to, edge) in &output.edges {
            if let (Some(from), Some(to)) = (mapping.get(*from), mapping.get(*to)) {
                graph.add_edge(*from, *to, *edge);
            }
        }
    }

    let index = JoinIndex::build(&graph);

    enum JoinWork {
        Server(Vec<String>),
        Location(Option<String>),
        EnvRef(String),
        Service {
            networks: Vec<String>,
            compose_file: String,
        },
        Zone(PathBuf),
    }

    for node_index in graph.node_indices() {
        let work = match &graph[node_index] {
            IrNode::NginxServer { server_names, .. } => JoinWork::Server(server_names.clone()),
            IrNode::NginxLocation { proxy_pass, .. } => JoinWork::Location(
                proxy_pass
                    .as_ref()
                    .map(|target| target.host.to_ascii_lowercase()),
            ),
            IrNode::EnvReference(reference) => JoinWork::EnvRef(reference.name.clone()),
            IrNode::ComposeService {
                networks,
                compose_file,
                ..
            } => JoinWork::Service {
                networks: networks.clone(),
                compose_file: compose_file.to_string_lossy().into_owned(),
            },
            IrNode::DnsZone { file_path, .. } => JoinWork::Zone(file_path.clone()),
            _ => continue,
        };

        match work {
            JoinWork::Server(names) => {
                for name in &names {
                    if let Some(records) = index.records_by_fqdn.get(name) {
                        for record in records {
                            if let IrNode::DnsRecord(dns_record) = &graph[*record]
                                && matches!(
                                    dns_record.rtype,
                                    DnsRecordType::A | DnsRecordType::Aaaa | DnsRecordType::Cname
                                )
                            {
                                graph.add_edge(node_index, *record, IrEdge::ResolvesTo);
                            }
                        }
                    }
                }
            }
            JoinWork::Location(Some(host)) => {
                if let Some(upstreams) = index.upstreams_by_name.get(&host) {
                    for upstream in upstreams {
                        graph.add_edge(node_index, *upstream, IrEdge::UsesUpstream);
                    }
                } else if let Some(services) = index.services_by_name.get(&host) {
                    for service in services {
                        graph.add_edge(node_index, *service, IrEdge::ProxiesTo);
                    }
                }
            }
            JoinWork::Location(None) => {}
            JoinWork::EnvRef(name) => {
                if let Some(vars) = index.envvars_by_name.get(&name) {
                    for var in vars {
                        graph.add_edge(node_index, *var, IrEdge::UsesEnvVar);
                    }
                }
            }
            JoinWork::Service {
                networks,
                compose_file,
            } => {
                for network in &networks {
                    if let Some(targets) = index.networks_by_name.get(&network.to_ascii_lowercase())
                    {
                        for target in targets {
                            graph.add_edge(node_index, *target, IrEdge::BelongsToNetwork);
                        }
                    }
                }
                for (defined_in, var) in &index.literal_envvars {
                    if *defined_in == compose_file {
                        graph.add_edge(node_index, *var, IrEdge::DefinesEnvVar);
                    }
                }
            }
            JoinWork::Zone(file_path) => {
                if let Some((zone_id, _)) = registry
                    .iter()
                    .find(|(_, source)| source.rel_path == file_path)
                    && let Some(records) = index.records_by_file.get(&zone_id)
                {
                    for record in records {
                        graph.add_edge(node_index, *record, IrEdge::Includes);
                    }
                }
            }
        }
    }

    Ir {
        graph,
        file_includes,
    }
}

pub fn node_label(node: &IrNode) -> String {
    match node {
        IrNode::DnsZone { origin, .. } => format!("zone {origin}"),
        IrNode::DnsRecord(record) => {
            format!("{} {} {}", record.fqdn, record.rtype, record.value)
        }
        IrNode::NginxServer { server_names, .. } => {
            let names = if server_names.is_empty() {
                "(default)".to_owned()
            } else {
                server_names.join(",")
            };
            format!("server {names}")
        }
        IrNode::NginxLocation { path, .. } => format!("location {path}"),
        IrNode::NginxUpstream { name, .. } => format!("upstream {name}"),
        IrNode::TlsCertPath { path, kind, .. } => format!("tls {kind} {path}"),
        IrNode::ComposeService { name, image, .. } => {
            format!("service {name} [{}]", image.as_deref().unwrap_or("-"))
        }
        IrNode::PublishedPort(port) => format!(
            "port {} {}:{}->{}",
            port.service,
            port.host_ip.as_deref().unwrap_or("0.0.0.0"),
            port.host_port,
            port.container_port
        ),
        IrNode::DockerNetwork { name, .. } => format!("net {name}"),
        IrNode::EnvVar(var) => format!("env {}", var.name),
        IrNode::EnvReference(reference) => {
            format!("env-ref ${{{}}}", reference.name)
        }
    }
}

pub fn node_span(node: &IrNode) -> Span {
    match node {
        IrNode::DnsZone { span, .. } => *span,
        IrNode::DnsRecord(record) => record.span,
        IrNode::NginxServer { span, .. } => *span,
        IrNode::NginxLocation { span, .. } => *span,
        IrNode::NginxUpstream { span, .. } => *span,
        IrNode::TlsCertPath { span, .. } => *span,
        IrNode::ComposeService { span, .. } => *span,
        IrNode::PublishedPort(port) => port.span,
        IrNode::DockerNetwork { span, .. } => *span,
        IrNode::EnvVar(var) => var.span,
        IrNode::EnvReference(reference) => reference.span,
    }
}

pub fn edge_rows(ir: &Ir) -> Vec<(usize, usize, IrEdge)> {
    use petgraph::visit::EdgeRef;
    ir.graph
        .edge_references()
        .map(|edge| (edge.source().index(), edge.target().index(), *edge.weight()))
        .collect()
}

/// Nodes as plain (index, node) pairs so presentation layers can iterate
/// without depending on petgraph.
pub fn node_rows(ir: &Ir) -> Vec<(usize, IrNode)> {
    ir.graph
        .node_indices()
        .map(|index| (index.index(), ir.graph[index].clone()))
        .collect()
}

pub fn to_dot(ir: &Ir) -> String {
    let mut out = String::from("digraph tautwire {\n  rankdir=LR;\n");
    for node_index in ir.graph.node_indices() {
        let label = escape_dot(&node_label(&ir.graph[node_index]));
        out.push_str(&format!("  n{} [label=\"{label}\"];\n", node_index.index()));
    }
    for edge in ir.graph.edge_references() {
        out.push_str(&format!(
            "  n{} -> n{} [label=\"{}\"];\n",
            edge.source().index(),
            edge.target().index(),
            edge.weight()
        ));
    }
    out.push_str("}\n");
    out
}

fn escape_dot(label: &str) -> String {
    label.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn to_json(ir: &Ir, registry: &SourceRegistry) -> CoreResult<String> {
    let mut nodes = Vec::new();
    for node_index in ir.graph.node_indices() {
        let node = &ir.graph[node_index];
        let span = node_span(node);
        let file = registry
            .path(span.file_id)
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        nodes.push(json!({
            "id": node_index.index(),
            "file": file,
            "line": span.line,
            "label": node_label(node),
            "node": node,
        }));
    }
    let mut edges = Vec::new();
    for edge in ir.graph.edge_references() {
        edges.push(json!({
            "from": edge.source().index(),
            "to": edge.target().index(),
            "kind": edge.weight().to_string(),
        }));
    }
    let mut includes = Vec::new();
    for (from, to) in &ir.file_includes {
        includes.push(json!({
            "from": registry.path(*from)?.to_string_lossy(),
            "to": registry.path(*to)?.to_string_lossy(),
        }));
    }
    let value = json!({ "nodes": nodes, "edges": edges, "file_includes": includes });
    serde_json::to_string_pretty(&value).map_err(|error| CoreError::Serialize(error.to_string()))
}

pub fn to_text(ir: &Ir, registry: &SourceRegistry) -> CoreResult<String> {
    let mut out = String::new();
    for (id, source) in registry.iter() {
        let mut nodes: Vec<(usize, String)> = ir
            .graph
            .node_indices()
            .filter(|index| node_span(&ir.graph[*index]).file_id == id)
            .map(|index| (index.index(), node_label(&ir.graph[index])))
            .collect();
        if nodes.is_empty() {
            continue;
        }
        out.push_str(&format!("== {} ==\n", source.rel_path.to_string_lossy()));
        nodes.sort_by_key(|(index, _)| *index);
        for (_, label) in nodes {
            out.push_str(&format!("  {label}\n"));
        }
    }
    out.push_str(&format!(
        "== relations ==\n  {} edges\n",
        ir.graph.edge_count()
    ));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::AdapterOutput;
    use crate::ir::{
        DnsRecord, DnsRecordType, EnvReference, EnvVar, NetworkScope, ProxyTarget, Span,
    };
    use std::path::Path;

    fn sp() -> Span {
        Span::new(FileId(0), 0, 1, 1)
    }

    fn registry_with(files: &[(&str, &str)]) -> SourceRegistry {
        let mut registry = SourceRegistry::default();
        for (path, content) in files {
            registry.register(PathBuf::from(*path), (*content).to_owned());
        }
        registry
    }

    #[test]
    fn joins_resolves_to_proxies_and_uses_env_var() {
        let registry = registry_with(&[
            ("api.conf", "server{server_name api.lab.local;}"),
            ("db.zone", "$ORIGIN lab.local."),
            (".env", "DB_PASS=x"),
        ]);
        let mut nginx = AdapterOutput::new();
        nginx.push_node(IrNode::NginxServer {
            server_names: vec!["api.lab.local.".to_owned()],
            listens: Vec::new(),
            is_default: false,
            scope: NetworkScope::Host,
            span: sp(),
        });
        let server_idx = 0;
        nginx.push_node(IrNode::NginxLocation {
            path: "/".to_owned(),
            server_names: vec!["api.lab.local.".to_owned()],
            proxy_pass: Some(ProxyTarget {
                scheme: "http".to_owned(),
                host: "backend".to_owned(),
                port: Some(3000),
                raw: "backend:3000".to_owned(),
                span: sp(),
            }),
            span: sp(),
        });
        let _ = server_idx;

        let mut zone = AdapterOutput::new();
        zone.push_node(IrNode::DnsRecord(DnsRecord {
            zone_origin: "lab.local.".to_owned(),
            raw_name: "api".to_owned(),
            fqdn: "api.lab.local.".to_owned(),
            rtype: DnsRecordType::A,
            value: "10.10.0.10".to_owned(),
            ttl: None,
            missing_trailing_dot_suspect: false,
            span: Span::new(FileId(1), 0, 1, 1),
        }));

        let mut compose = AdapterOutput::new();
        compose.push_node(IrNode::ComposeService {
            compose_file: Path::new("compose.yaml").to_path_buf(),
            name: "backend".to_owned(),
            image: None,
            image_span: None,
            networks: Vec::new(),
            span: Span::new(FileId(2), 0, 1, 1),
        });
        compose.push_node(IrNode::EnvReference(EnvReference {
            name: "DB_PASS".to_owned(),
            has_default: false,
            error_modifier: false,
            used_by_service: "backend".to_owned(),
            span: Span::new(FileId(2), 5, 6, 1),
        }));

        let mut env = AdapterOutput::new();
        env.push_node(IrNode::EnvVar(EnvVar {
            name: "DB_PASS".to_owned(),
            defined_in: Path::new(".env").to_path_buf(),
            has_value: true,
            span: Span::new(FileId(3), 0, 1, 1),
        }));

        let ir = build_ir(
            &registry,
            vec![
                (FileId(0), nginx),
                (FileId(1), zone),
                (FileId(2), compose),
                (FileId(3), env),
            ],
            Vec::new(),
        );

        let has_edge = |from_label: &str, edge: IrEdge| {
            ir.graph.edge_references().any(|reference| {
                *reference.weight() == edge
                    && node_label(&ir.graph[reference.source()]).contains(from_label)
            })
        };
        assert!(has_edge("server", IrEdge::ResolvesTo));
        assert!(has_edge("location", IrEdge::ProxiesTo));
        assert!(has_edge("env-ref", IrEdge::UsesEnvVar));
    }

    #[test]
    fn joins_includes_zone_statement_to_its_records() {
        let registry = registry_with(&[
            ("bind/named.conf", "zone \"lab.local\" {…}"),
            ("bind/zones/db.lab.local", "$ORIGIN lab.local."),
        ]);
        let mut named = AdapterOutput::new();
        named.push_node(IrNode::DnsZone {
            origin: "lab.local.".to_owned(),
            file_path: PathBuf::from("bind/zones/db.lab.local"),
            span: Span::new(FileId(0), 0, 1, 1),
        });
        let mut zone = AdapterOutput::new();
        zone.push_node(IrNode::DnsRecord(DnsRecord {
            zone_origin: "lab.local.".to_owned(),
            raw_name: "api".to_owned(),
            fqdn: "api.lab.local.".to_owned(),
            rtype: DnsRecordType::A,
            value: "10.10.0.10".to_owned(),
            ttl: None,
            missing_trailing_dot_suspect: false,
            span: Span::new(FileId(1), 0, 1, 1),
        }));

        let ir = build_ir(
            &registry,
            vec![(FileId(0), named), (FileId(1), zone)],
            Vec::new(),
        );
        assert!(
            ir.graph
                .edge_references()
                .any(|reference| *reference.weight() == IrEdge::Includes)
        );
    }

    #[test]
    fn exports_dot_json_and_text() {
        let registry = registry_with(&[("compose.yaml", "services: {}")]);
        let mut compose = AdapterOutput::new();
        compose.push_node(IrNode::DockerNetwork {
            name: "labnet".to_owned(),
            span: sp(),
        });
        let ir = build_ir(&registry, vec![(FileId(0), compose)], Vec::new());

        let dot = to_dot(&ir);
        assert!(dot.starts_with("digraph tautwire {"));
        assert!(dot.contains("net labnet"));

        let json = to_json(&ir, &registry).unwrap();
        assert!(json.contains("\"nodes\""));
        assert!(json.contains("labnet"));

        let text = to_text(&ir, &registry).unwrap();
        assert!(text.contains("net labnet"));
        assert!(text.contains("0 edges"));
    }
}
