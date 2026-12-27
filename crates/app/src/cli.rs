//! surface (plans, SARIF) arrives in phase 3.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use tautwire_core::ir::{Diagnostic, FileId, Severity, SeverityCounts, SourceRegistry};
use tautwire_core::snapshot::Snapshot;
use tautwire_core::{analyze, graph};

use crate::i18n::{self, Locale};

#[derive(Debug, Parser)]
#[command(
    name = "tautwire",
    version,
    about = "Cross-validate BIND9, Nginx, Docker Compose and .env configurations",
    subcommand_negates_reqs = true
)]
pub struct Cli {
    /// Analysis root (plays the role of /etc).
    #[arg(long, global = true, default_value = ".")]
    pub root: PathBuf,

    /// State directory for plans and backups (used from Phase 2).
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,

    /// Output format.
    #[arg(long, global = true, value_enum, default_value_t = Format::Text)]
    pub format: Format,

    /// Disable colored output.
    #[arg(long, global = true)]
    pub no_color: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run all static cross-validation rules (read-only).
    Check,

    /// Export the configuration topology (read-only).
    Graph {
        /// Export format for the topology.
        #[arg(long, value_enum, default_value_t = EmitFormat::Text)]
        emit: EmitFormat,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EmitFormat {
    Text,
    Json,
    Dot,
}

pub fn run(cli: Cli) -> Result<u8> {
    let locale = Locale::from_env();
    match cli.command {
        Command::Check => run_check(&cli, locale),
        Command::Graph { emit } => run_graph(&cli, emit),
    }
}


fn run_check(cli: &Cli, locale: Locale) -> Result<u8> {
    let tree = load(cli)?;
    let analysis = analyze_all(&tree);
    match cli.format {
        Format::Text => render_text(
            &analysis.diagnostics,
            &tree.registry,
            &tree.snapshot,
            locale,
            cli.no_color,
        )?,
        Format::Json => render_json(&analysis.diagnostics, &tree.registry, locale)?,
    }
    if analysis.has_errors() { Ok(1) } else { Ok(0) }
}


fn run_graph(cli: &Cli, emit: EmitFormat) -> Result<u8> {
    let tree = load(cli)?;
    let analysis = analyze_all(&tree);
    let output =
        match emit {
            EmitFormat::Text => graph::to_text(&analysis.ir, &tree.registry)
                .context("exporting topology as text")?,
            EmitFormat::Dot => graph::to_dot(&analysis.ir),
            EmitFormat::Json => graph::to_json(&analysis.ir, &tree.registry)
                .context("exporting topology as JSON")?,
        };
    println!("{output}");
    Ok(0)
}


struct LoadedView {
    snapshot: Snapshot,
    registry: SourceRegistry,
    includes: Vec<(FileId, FileId)>,
    loader_diagnostics: Vec<Diagnostic>,
}

fn load(cli: &Cli) -> Result<LoadedView> {
    let tree = tautwire_ops::fs_loader::load_root(&cli.root)
        .with_context(|| format!("loading analysis root `{}`", cli.root.display()))?;
    let loader_diagnostics = tree
        .issues
        .iter()
        .filter_map(|issue| issue.to_diagnostic(&tree.registry))
        .collect();
    Ok(LoadedView {
        snapshot: tree.snapshot,
        registry: tree.registry,
        includes: tree.includes,
        loader_diagnostics,
    })
}

fn analyze_all(view: &LoadedView) -> tautwire_core::Analysis {
    analyze(
        &view.snapshot,
        &view.registry,
        view.includes.clone(),
        view.loader_diagnostics.clone(),
    )
}


fn render_text(
    diagnostics: &[Diagnostic],
    registry: &SourceRegistry,
    snapshot: &Snapshot,
    locale: Locale,
    no_color: bool,
) -> Result<()> {
    let counts = SeverityCounts::count_of(diagnostics);
    println!(
        "checked {} files: {} errors, {} warnings",
        parseable_count(snapshot),
        counts.errors,
        counts.warnings
    );
    if diagnostics.is_empty() {
        return Ok(());
    }

    let files: BTreeMap<String, String> = registry
        .iter()
        .map(|(_, source)| {
            (
                source.rel_path.to_string_lossy().into_owned(),
                source.content.clone(),
            )
        })
        .collect();

    for diagnostic in diagnostics {
        let Ok(path) = registry.path(diagnostic.primary_span.file_id) else {
            continue;
        };
        let path = path.to_string_lossy().into_owned();
        let kind = match diagnostic.severity {
            Severity::Error => ariadne::ReportKind::Error,
            Severity::Warning => ariadne::ReportKind::Warning,
            Severity::Info => ariadne::ReportKind::Advice,
        };
        let mut builder = ariadne::Report::build(
            kind,
            (
                path.clone(),
                diagnostic.primary_span.byte_start..diagnostic.primary_span.byte_end,
            ),
        )
        .with_code(diagnostic.code.as_str())
        .with_message(i18n::message(locale, &diagnostic.kind))
        .with_config(
            ariadne::Config::new()
                .with_color(!no_color)
                .with_index_type(ariadne::IndexType::Byte),
        )
        .with_label(ariadne::Label::new((
            path.clone(),
            diagnostic.primary_span.byte_start..diagnostic.primary_span.byte_end,
        )));

        for related in &diagnostic.related_spans {
            if let Ok(rel_path) = registry.path(related.span.file_id) {
                builder = builder.with_label(
                    ariadne::Label::new((
                        rel_path.to_string_lossy().into_owned(),
                        related.span.byte_start..related.span.byte_end,
                    ))
                    .with_message(i18n::related_label(locale, related.role)),
                );
            }
        }

        if let Some(help) = i18n::help(locale, &diagnostic.kind) {
            builder = builder.with_help(help);
        }

        let cache_files = files.clone();
        let cache = ariadne::FnCache::new(move |id: &String| {
            cache_files
                .get(id)
                .cloned()
                .ok_or_else(|| format!("unknown source file: {id}"))
        });
        builder
            .finish()
            .eprint(cache)
            .context("rendering diagnostic")?;
    }
    Ok(())
}

fn parseable_count(snapshot: &Snapshot) -> usize {
    snapshot
        .files
        .values()
        .filter(|entry| entry.kind.is_parseable())
        .count()
}


#[derive(Serialize)]
struct DiagnosticDto {
    code: String,
    severity: String,
    message: String,
    help: Option<String>,
    file: String,
    line: usize,
    col: Option<usize>,
    byte_start: usize,
    byte_end: usize,
    related: Vec<RelatedDto>,
}

#[derive(Serialize)]
struct RelatedDto {
    file: String,
    line: usize,
    role: String,
    byte_start: usize,
    byte_end: usize,
}

#[derive(Serialize)]
struct CheckJson {
    root: String,
    summary: BTreeMap<String, usize>,
    diagnostics: Vec<DiagnosticDto>,
}

fn render_json(
    diagnostics: &[Diagnostic],
    registry: &SourceRegistry,
    locale: Locale,
) -> Result<()> {
    let counts = SeverityCounts::count_of(diagnostics);
    let mut summary = BTreeMap::new();
    summary.insert("errors".to_owned(), counts.errors);
    summary.insert("warnings".to_owned(), counts.warnings);
    summary.insert("infos".to_owned(), counts.infos);

    let mut dtos = Vec::with_capacity(diagnostics.len());
    for diagnostic in diagnostics {
        let Ok(path) = registry.path(diagnostic.primary_span.file_id) else {
            continue;
        };
        let mut related = Vec::new();
        for rel in &diagnostic.related_spans {
            if let Ok(rel_path) = registry.path(rel.span.file_id) {
                related.push(RelatedDto {
                    file: rel_path.to_string_lossy().into_owned(),
                    line: rel.span.line,
                    role: format!("{:?}", rel.role),
                    byte_start: rel.span.byte_start,
                    byte_end: rel.span.byte_end,
                });
            }
        }
        dtos.push(DiagnosticDto {
            code: diagnostic.code.as_str().to_owned(),
            severity: diagnostic.severity.to_string(),
            message: i18n::message(locale, &diagnostic.kind),
            help: i18n::help(locale, &diagnostic.kind),
            file: path.to_string_lossy().into_owned(),
            line: diagnostic.primary_span.line,
            col: diagnostic.primary_span.col,
            byte_start: diagnostic.primary_span.byte_start,
            byte_end: diagnostic.primary_span.byte_end,
            related,
        });
    }

    let payload = CheckJson {
        root: String::new(),
        summary,
        diagnostics: dtos,
    };
    let json = serde_json::to_string_pretty(&payload).context("serializing diagnostics")?;
    println!("{json}");
    Ok(())
}
