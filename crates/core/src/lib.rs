//! Pure analysis engine for BIND9, Nginx, Docker Compose and .env
//! configurations: no disk writes, no subprocesses, no UI. External
//! unwrap/expect in library code).
//! The public pipeline is analyze(): it takes the snapshot loaded by
//! ops::fs_loader and produces the topology graph with diagnostics
//! in a stable order.

pub mod adapters;
pub mod error;
pub mod graph;
pub mod ir;
pub mod patch;
pub mod plan;
pub mod rules;
pub mod snapshot;

use std::collections::HashMap;
use std::path::PathBuf;

use adapters::AdapterOutput;
use ir::{Diagnostic, FileId, IrNode, SeverityCounts, SourceRegistry};
use snapshot::{FileKind, Snapshot};

#[derive(Debug, Clone)]
pub struct Analysis {
    pub ir: graph::Ir,
    pub diagnostics: Vec<Diagnostic>,
    pub counts: SeverityCounts,
}

impl Analysis {
    pub fn has_errors(&self) -> bool {
        self.counts.has_errors()
    }
}

pub fn analyze(
    snapshot: &Snapshot,
    registry: &SourceRegistry,
    file_includes: Vec<(FileId, FileId)>,
    loader_diagnostics: Vec<Diagnostic>,
) -> Analysis {
    let mut diagnostics = loader_diagnostics;
    let mut outputs: Vec<(FileId, AdapterOutput)> = Vec::new();

    let mut zone_origins: HashMap<PathBuf, String> = HashMap::new();

    for (file_id, source) in registry.iter() {
        let Some(entry) = snapshot.entry(&source.rel_path) else {
            continue;
        };
        if !entry.kind.is_parseable() {
            continue;
        }
        let content = source.content.as_str();
        match &entry.kind {
            FileKind::BindConfig => {
                let output =
                    adapters::bind9::parse_named_conf(file_id, &source.rel_path, content, registry);
                for node in &output.nodes {
                    if let IrNode::DnsZone {
                        origin, file_path, ..
                    } = node
                    {
                        zone_origins
                            .entry(file_path.clone())
                            .or_insert_with(|| origin.clone());
                    }
                }
                outputs.push((file_id, output));
            }
            FileKind::NginxConfig => {
                outputs.push((
                    file_id,
                    adapters::nginx::parse_nginx(file_id, &source.rel_path, content),
                ));
            }
            FileKind::ComposeYaml => {
                outputs.push((
                    file_id,
                    adapters::compose::parse_compose(file_id, &source.rel_path, content),
                ));
            }
            FileKind::DotEnv => {
                outputs.push((
                    file_id,
                    adapters::env::parse_env(file_id, &source.rel_path, content),
                ));
            }
            FileKind::BindZone { origin } => {
                let initial_origin = zone_origins
                    .get(&source.rel_path)
                    .cloned()
                    .unwrap_or_else(|| origin.clone());
                outputs.push((
                    file_id,
                    adapters::bind9::parse_zone(
                        file_id,
                        &source.rel_path,
                        content,
                        &initial_origin,
                    ),
                ));
            }
            _ => {}
        }
    }

    for (_, output) in &outputs {
        diagnostics.extend(output.diagnostics.iter().cloned());
    }

    let ir = graph::build_ir(registry, outputs, file_includes);
    diagnostics.extend(rules::evaluate(&ir, snapshot));
    diagnostics.sort_by_key(Diagnostic::sort_key);

    let counts = SeverityCounts::count_of(&diagnostics);
    Analysis {
        ir,
        diagnostics,
        counts,
    }
}
