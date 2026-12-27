//! Complete CLI surface (SPEC section 4).
//! Exit codes: 0 clean; 1 error diagnostics, failed verification or
//! a blocked plan; 2 operational failures. `apply` is the only flow
//! that writes under --root and asks for confirmation unless --yes.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_sarif::sarif;

use tautwire_core::ir::{
    Diagnostic, DnsRecordType, Severity, SeverityCounts, SourceRegistry, Span,
};
use tautwire_core::plan::{ChangeOp, Plan, PlanStatus, VerificationResult, VerificationStatus};
use tautwire_core::snapshot::{FileKind, Snapshot};
use tautwire_core::{analyze, graph};
use tautwire_ops::backup::{apply_plan, rollback_plan};
use tautwire_ops::fs_loader::{LoadedTree, load_root};
use tautwire_ops::store::{
    default_state_dir, discard_pending_plan, list_pending_plans, load_pending_plan,
    save_pending_plan,
};
use tautwire_ops::{ProposeError, propose_plan, verifier};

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

    /// State directory for plans and backups (default: $XDG_STATE_HOME/tautwire).
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,

    /// Output format (sarif applies to `check`).
    #[arg(long, global = true, value_enum, default_value_t = Format::Text)]
    pub format: Format,

    /// Disable colored output.
    #[arg(long, global = true)]
    pub no_color: bool,

    /// UI language (default: autodetected from LC_ALL/LANG).
    #[arg(long, global = true, value_enum)]
    pub lang: Option<CliLocale>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run all static cross-validation rules (read-only).
    Check {
        /// Also run the external verifiers on a staging copy.
        #[arg(long)]
        verify: bool,
    },

    /// Export the configuration topology (read-only).
    Graph {
        /// Export format for the topology.
        #[arg(long, value_enum, default_value_t = EmitFormat::Text)]
        emit: EmitFormat,
    },

    /// Create, inspect or discard change plans (never writes under --root).
    #[command(subcommand)]
    Plan(PlanCommand),

    /// Apply a pending plan (the only flow that writes under --root).
    Apply {
        plan_id: String,
        /// Skip the interactive confirmation (for scripts).
        #[arg(long)]
        yes: bool,
    },

    /// Restore the backup of an applied plan byte-for-byte.
    Rollback { plan_id: String },

    /// Open the interactive terminal UI.
    Tui,

    /// Start the MCP server over stdio.
    Mcp,
}

#[derive(Debug, Subcommand)]
pub enum PlanCommand {
    /// Plan a service image tag change.
    #[command(name = "image-tag")]
    ImageTag {
        /// Compose service to retag.
        #[arg(long)]
        service: String,
        /// New image tag.
        #[arg(long)]
        tag: String,
        /// Compose file (default: the only compose file under --root).
        #[arg(long)]
        compose: Option<PathBuf>,
    },

    /// Plan the creation or update of a DNS record.
    #[command(name = "dns-set")]
    DnsSet {
        /// Zone origin (e.g. `lab.local.`).
        #[arg(long)]
        zone: String,
        /// Record name (relative or absolute).
        #[arg(long)]
        name: String,
        /// Record type.
        #[arg(long = "type", value_enum, ignore_case = true)]
        record_type: CliRecordType,
        /// Record value (IP, canonical name or text).
        #[arg(long)]
        value: String,
        /// Record TTL.
        #[arg(long)]
        ttl: Option<u32>,
    },

    /// Plan the removal of a DNS record.
    #[command(name = "dns-remove")]
    DnsRemove {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        name: String,
        #[arg(long = "type", value_enum, ignore_case = true)]
        record_type: CliRecordType,
    },

    /// Plan the creation or update of a proxy route.
    #[command(name = "route-set")]
    RouteSet {
        /// server_name of the nginx block.
        #[arg(long)]
        server: String,
        /// Location path (e.g. `/api`).
        #[arg(long)]
        path: String,
        /// proxy_pass target URL.
        #[arg(long)]
        target: String,
        /// TLS certificate path to reference (optional).
        #[arg(long)]
        tls_cert: Option<String>,
    },

    /// Plan the removal of a proxy route.
    #[command(name = "route-remove")]
    RouteRemove {
        #[arg(long)]
        server: String,
        #[arg(long)]
        path: String,
    },

    /// List pending plans.
    List,

    /// Show one pending plan in full.
    Show { plan_id: String },

    /// Discard a pending plan.
    Discard { plan_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EmitFormat {
    Text,
    Json,
    Dot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliRecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

impl From<CliRecordType> for DnsRecordType {
    fn from(value: CliRecordType) -> Self {
        match value {
            CliRecordType::A => Self::A,
            CliRecordType::Aaaa => Self::Aaaa,
            CliRecordType::Cname => Self::Cname,
            CliRecordType::Txt => Self::Txt,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliLocale {
    En,
    Es,
}

impl From<CliLocale> for crate::i18n::Locale {
    fn from(value: CliLocale) -> Self {
        match value {
            CliLocale::En => Self::En,
            CliLocale::Es => Self::Es,
        }
    }
}

fn resolve_locale(cli: &Cli) -> Locale {
    cli.lang.map(Locale::from).unwrap_or_else(Locale::from_env)
}

pub fn run(cli: Cli) -> Result<u8> {
    let locale = resolve_locale(&cli);
    let state_dir = cli.state_dir.clone().unwrap_or_else(default_state_dir);
    match &cli.command {
        Command::Check { verify } => run_check(&cli, *verify, locale),
        Command::Graph { emit } => run_graph(&cli, *emit),
        Command::Plan(plan) => {
            ensure_supported_format(&cli)?;
            run_plan(&cli, plan, locale, &state_dir)
        }
        Command::Apply { plan_id, yes } => {
            ensure_supported_format(&cli)?;
            run_apply(&cli, plan_id, *yes, &state_dir, locale)
        }
        Command::Rollback { plan_id } => {
            ensure_supported_format(&cli)?;
            run_rollback(&cli, plan_id, &state_dir, locale)
        }
        Command::Tui => {
            crate::tui::run(&cli.root, &state_dir, locale)?;
            Ok(0)
        }
        Command::Mcp => {
            crate::mcp::run(&cli.root, &state_dir, locale)?;
            Ok(0)
        }
    }
}

fn ensure_supported_format(cli: &Cli) -> Result<()> {
    if cli.format == Format::Sarif {
        bail!("--format sarif applies to the `check` subcommand only");
    }
    Ok(())
}

fn load_tree(cli: &Cli) -> Result<LoadedTree> {
    load_root(&cli.root).with_context(|| format!("loading analysis root `{}`", cli.root.display()))
}

fn analyze_tree(tree: &LoadedTree) -> tautwire_core::Analysis {
    let loader_diagnostics = tree
        .issues
        .iter()
        .filter_map(|issue| issue.to_diagnostic(&tree.registry))
        .collect();
    analyze(
        &tree.snapshot,
        &tree.registry,
        tree.includes.clone(),
        loader_diagnostics,
    )
}

fn run_check(cli: &Cli, verify: bool, locale: Locale) -> Result<u8> {
    let tree = load_tree(cli)?;
    let analysis = analyze_tree(&tree);

    let verifications = if verify {
        let staging = verifier::stage_tree(&cli.root, &tree.snapshot, &BTreeMap::new())
            .context("building verification staging")?;
        verifier::verify_staged(&staging, &tree.snapshot)
    } else {
        Vec::new()
    };

    match cli.format {
        Format::Text => {
            render_text(
                &analysis.diagnostics,
                &tree.registry,
                &tree.snapshot,
                locale,
                cli.no_color,
            )?;
            print!("{}", verifications_text(&verifications));
        }
        Format::Json => {
            render_json(
                &analysis.diagnostics,
                &tree.registry,
                &verifications,
                locale,
            )?;
        }
        Format::Sarif => {
            let payload = render_sarif(&analysis.diagnostics, &tree.registry, locale)?;
            println!("{payload}");
            if !verifications.is_empty() {
                eprint!("{}", verifications_text(&verifications));
            }
        }
    }

    let verification_failed = verifications
        .iter()
        .any(|result| matches!(result.status, VerificationStatus::Failed { .. }));
    if analysis.has_errors() || verification_failed {
        Ok(1)
    } else {
        Ok(0)
    }
}

fn run_graph(cli: &Cli, emit: EmitFormat) -> Result<u8> {
    let tree = load_tree(cli)?;
    let analysis = analyze_tree(&tree);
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

fn run_plan(cli: &Cli, command: &PlanCommand, locale: Locale, state_dir: &Path) -> Result<u8> {
    match command {
        PlanCommand::List => {
            let plans = list_pending_plans(state_dir).with_context(|| {
                format!("reading {}", state_dir.join("pending_plans").display())
            })?;
            match cli.format {
                Format::Json => {
                    let payload = serde_json::json!({ "pending_plans": plans });
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                }
                _ => render_plan_list(&plans, locale),
            }
            Ok(0)
        }
        PlanCommand::Show { plan_id } => {
            let plan = load_pending_plan(state_dir, plan_id)
                .with_context(|| format!("loading plan `{plan_id}`"))?;
            render_plan(&plan, cli.format, locale)?;
            Ok(0)
        }
        PlanCommand::Discard { plan_id } => {
            let removed = discard_pending_plan(state_dir, plan_id)
                .with_context(|| format!("discarding plan `{plan_id}`"))?;
            match cli.format {
                Format::Json => println!(
                    "{}",
                    serde_json::json!({ "discarded": removed, "plan_id": plan_id })
                ),
                _ => {
                    let message = if removed {
                        i18n::status_discarded(locale, plan_id)
                    } else {
                        i18n::status_no_pending(locale, plan_id)
                    };
                    println!("{message}");
                }
            }
            Ok(0)
        }
        PlanCommand::ImageTag {
            service,
            tag,
            compose,
        } => {
            let tree = load_tree(cli)?;
            let compose_file = resolve_compose_file(&tree, compose.as_ref())?;
            create_plan(
                cli,
                locale,
                state_dir,
                vec![ChangeOp::SetServiceImageTag {
                    compose_file,
                    service: service.clone(),
                    new_tag: tag.clone(),
                }],
            )
        }
        PlanCommand::DnsSet {
            zone,
            name,
            record_type,
            value,
            ttl,
        } => create_plan(
            cli,
            locale,
            state_dir,
            vec![ChangeOp::UpsertDnsRecord {
                zone: zone.clone(),
                name: name.clone(),
                record_type: (*record_type).into(),
                value: value.clone(),
                ttl: *ttl,
            }],
        ),
        PlanCommand::DnsRemove {
            zone,
            name,
            record_type,
        } => create_plan(
            cli,
            locale,
            state_dir,
            vec![ChangeOp::RemoveDnsRecord {
                zone: zone.clone(),
                name: name.clone(),
                record_type: (*record_type).into(),
            }],
        ),
        PlanCommand::RouteSet {
            server,
            path,
            target,
            tls_cert,
        } => create_plan(
            cli,
            locale,
            state_dir,
            vec![ChangeOp::UpsertProxyRoute {
                server_name: server.clone(),
                path: path.clone(),
                target: target.clone(),
                tls_cert: tls_cert.clone(),
            }],
        ),
        PlanCommand::RouteRemove { server, path } => create_plan(
            cli,
            locale,
            state_dir,
            vec![ChangeOp::RemoveProxyRoute {
                server_name: server.clone(),
                path: path.clone(),
            }],
        ),
    }
}

fn resolve_compose_file(tree: &LoadedTree, requested: Option<&PathBuf>) -> Result<PathBuf> {
    if let Some(path) = requested {
        let rel = PathBuf::from(path);
        if tree.registry.file_id(&rel).is_none() {
            bail!(
                "compose file `{}` is not part of the analysis under --root",
                rel.display()
            );
        }
        return Ok(rel);
    }
    let mut found: Vec<PathBuf> = tree
        .snapshot
        .files
        .iter()
        .filter(|(_, entry)| entry.kind == FileKind::ComposeYaml)
        .map(|(rel, _)| rel.clone())
        .collect();
    found.sort();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => bail!("no compose file found under --root"),
        _ => bail!("multiple compose files found under --root; pass --compose explicitly"),
    }
}

fn create_plan(cli: &Cli, locale: Locale, state_dir: &Path, ops: Vec<ChangeOp>) -> Result<u8> {
    let tree = load_tree(cli)?;
    let plan = match propose_plan(&tree, ops) {
        Ok(plan) => plan,
        Err(ProposeError::Invalid(error)) => {
            return Err(anyhow::Error::new(error));
        }
        Err(ProposeError::Ops(error)) => return Err(anyhow::Error::new(error)),
    };
    save_pending_plan(state_dir, &plan)
        .with_context(|| format!("saving plan under {}", state_dir.display()))?;
    render_plan(&plan, cli.format, locale)?;
    if cli.format == Format::Text {
        println!("{}", i18n::status_saved_pending(locale, &plan.plan_id));
    }
    if plan.is_applicable() { Ok(0) } else { Ok(1) }
}

fn run_apply(cli: &Cli, plan_id: &str, yes: bool, state_dir: &Path, locale: Locale) -> Result<u8> {
    let plan = load_pending_plan(state_dir, plan_id)
        .with_context(|| format!("loading pending plan `{plan_id}`"))?;

    if !yes {
        let confirmed = prompt_confirmation(plan_id, &plan)?;
        if !confirmed {
            println!("{}", i18n::status_aborted(locale));
            return Ok(1);
        }
    }

    let hook = |root: &std::path::Path| crate::viewmodel::run_post_verification(root);
    apply_plan(&cli.root, state_dir, &plan, Some(&hook))
        .with_context(|| format!("applying plan `{plan_id}`"))?;

    let files = plan.proposed_files.len();
    match cli.format {
        Format::Json => println!(
            "{}",
            serde_json::json!({ "applied": plan.plan_id, "files": files })
        ),
        _ => println!(
            "applied plan `{}` ({} file(s) changed)",
            plan.plan_id, files
        ),
    }
    Ok(0)
}

fn run_rollback(cli: &Cli, plan_id: &str, state_dir: &Path, locale: Locale) -> Result<u8> {
    let restored = rollback_plan(&cli.root, state_dir, plan_id)
        .with_context(|| format!("rolling back plan `{plan_id}`"))?;
    match cli.format {
        Format::Json => println!(
            "{}",
            serde_json::json!({ "rolled_back": plan_id, "files": restored })
        ),
        _ => println!("{}", i18n::status_rolled_back(locale, plan_id, restored)),
    }
    Ok(0)
}

fn prompt_confirmation(plan_id: &str, plan: &Plan) -> Result<bool> {
    println!(
        "plan `{plan_id}`: {} operation(s), {} file(s) changed, status: {}",
        plan.ops.len(),
        plan.proposed_files.len(),
        status_label(plan.status)
    );
    for diff in &plan.diffs {
        println!("{}", diff.unified.trim_end_matches('\n'));
    }
    print!("apply this plan? [y/N] ");
    let _ = std::io::stdout().flush();
    let stdin = std::io::stdin();
    let mut line = String::new();
    stdin
        .lock()
        .read_line(&mut line)
        .context("reading confirmation")?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn status_label(status: PlanStatus) -> &'static str {
    match status {
        PlanStatus::Applicable => "APPLICABLE",
        PlanStatus::Blocked => "BLOCKED",
    }
}

fn render_plan_list(plans: &[Plan], locale: Locale) {
    if plans.is_empty() {
        println!("{}", i18n::status_no_pending_plans(locale));
        return;
    }
    for plan in plans {
        println!(
            "{:<28} {:<10} {} op(s)  {}",
            plan.plan_id,
            status_label(plan.status),
            plan.ops.len(),
            plan.created_at
        );
    }
}

fn render_plan(plan: &Plan, format: Format, locale: Locale) -> Result<()> {
    if format == Format::Json {
        println!("{}", serde_json::to_string_pretty(plan)?);
        return Ok(());
    }
    println!("plan: {}", plan.plan_id);
    println!("created: {}", plan.created_at);
    println!("root: {}", plan.root_path.display());
    println!("status: {}", status_label(plan.status));
    if let Some(reason) = &plan.blocked_reason {
        println!("blocked because: {reason}");
    }
    let before = SeverityCounts::count_of(&plan.diagnostics_before);
    let after = SeverityCounts::count_of(&plan.diagnostics_after);
    println!(
        "diagnostics: {} error(s)/{} warning(s) -> {} error(s)/{} warning(s)",
        before.errors, before.warnings, after.errors, after.warnings
    );
    if !plan.ops.is_empty() {
        println!("operations:");
        for op in &plan.ops {
            println!("  - {op:?}");
        }
    }
    if !plan.diffs.is_empty() {
        println!("proposed changes:");
        for diff in &plan.diffs {
            println!("{}", diff.unified.trim_end_matches('\n'));
        }
    }
    if !plan.external_checks.is_empty() {
        println!("external checks:");
        print!("{}", verifications_text(&plan.external_checks));
    }
    let _ = locale;
    Ok(())
}

fn verifications_text(verifications: &[VerificationResult]) -> String {
    let mut out = String::new();
    for result in verifications {
        let label = match &result.status {
            VerificationStatus::Pass => "PASS".to_owned(),
            VerificationStatus::Failed { .. } => "FAILED".to_owned(),
            VerificationStatus::Skipped { reason } => format!("skipped ({reason})"),
        };
        out.push_str(&format!("  {}: {}\n", result.tool, label));
        if let VerificationStatus::Failed { output } = &result.status {
            for line in output.lines().take(5) {
                out.push_str(&format!("    {line}\n"));
            }
        }
    }
    out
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
        "{}",
        i18n::summary_line(
            locale,
            parseable_count(snapshot),
            counts.errors,
            counts.warnings
        )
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
struct VerificationDto {
    tool: String,
    state: String,
    output: Option<String>,
    reason: Option<String>,
}

#[derive(Serialize)]
struct CheckJson {
    summary: BTreeMap<String, usize>,
    diagnostics: Vec<DiagnosticDto>,
    verifications: Vec<VerificationDto>,
}

fn render_json(
    diagnostics: &[Diagnostic],
    registry: &SourceRegistry,
    verifications: &[VerificationResult],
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

    let verification_dtos = verifications
        .iter()
        .map(|result| {
            let (state, output, reason) = match &result.status {
                VerificationStatus::Pass => ("pass".to_owned(), None, None),
                VerificationStatus::Failed { output } => {
                    ("failed".to_owned(), Some(output.clone()), None)
                }
                VerificationStatus::Skipped { reason } => {
                    ("skipped".to_owned(), None, Some(reason.clone()))
                }
            };
            VerificationDto {
                tool: result.tool.clone(),
                state,
                output,
                reason,
            }
        })
        .collect();

    let payload = CheckJson {
        summary,
        diagnostics: dtos,
        verifications: verification_dtos,
    };
    let json = serde_json::to_string_pretty(&payload).context("serializing diagnostics")?;
    println!("{json}");
    Ok(())
}

/// Full Diagnostic -> SARIF 2.1.0 mapping (levels, rules, byte ranges).
fn render_sarif(
    diagnostics: &[Diagnostic],
    registry: &SourceRegistry,
    locale: Locale,
) -> Result<String> {
    use std::collections::HashMap;

    let level_of = |severity: Severity| match severity {
        Severity::Error => sarif::ResultLevel::Error,
        Severity::Warning => sarif::ResultLevel::Warning,
        Severity::Info => sarif::ResultLevel::Note,
    };

    let location_of = |span: &Span, message: Option<String>| -> sarif::Location {
        let path = registry
            .path(span.file_id)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let column = span.col.unwrap_or(1);
        let width = span.byte_end.saturating_sub(span.byte_start).max(1);
        let physical = sarif::PhysicalLocation::builder()
            .artifact_location(sarif::ArtifactLocation::builder().uri(&path).build())
            .region(
                sarif::Region::builder()
                    .byte_offset(span.byte_start as i64)
                    .byte_length(width as i64)
                    .start_line(span.line as i64)
                    .start_column(column as i64)
                    .end_line(span.line as i64)
                    .end_column((column + width) as i64)
                    .build(),
            )
            .build();
        match message {
            Some(text) => sarif::Location::builder()
                .physical_location(physical)
                .message(sarif::Message::builder().text(&text).build())
                .build(),
            None => sarif::Location::builder()
                .physical_location(physical)
                .build(),
        }
    };

    let mut rule_index: HashMap<String, i64> = HashMap::new();
    let mut rules: Vec<sarif::ReportingDescriptor> = Vec::new();
    for diagnostic in diagnostics {
        let code = diagnostic.code.as_str();
        if rule_index.contains_key(code) {
            continue;
        }
        rule_index.insert(code.to_owned(), rules.len() as i64);
        let description = i18n::help(locale, &diagnostic.kind)
            .unwrap_or_else(|| i18n::message(locale, &diagnostic.kind));
        rules.push(
            sarif::ReportingDescriptor::builder()
                .id(code)
                .full_description(&description)
                .build(),
        );
    }

    let results: Vec<sarif::Result> = diagnostics
        .iter()
        .map(|diagnostic| {
            let code = diagnostic.code.as_str();
            let index = rule_index.get(code).copied().unwrap_or(-1);
            let mut message_text = i18n::message(locale, &diagnostic.kind);
            if let Some(help) = i18n::help(locale, &diagnostic.kind) {
                message_text.push_str("\n\nhelp: ");
                message_text.push_str(&help);
            }
            let related: Vec<sarif::Location> = diagnostic
                .related_spans
                .iter()
                .map(|related| {
                    location_of(
                        &related.span,
                        Some(i18n::related_label(locale, related.role)),
                    )
                })
                .collect();
            sarif::Result::builder()
                .rule_id(code)
                .rule_index(index)
                .level(level_of(diagnostic.severity))
                .message(sarif::Message::builder().text(&message_text).build())
                .locations(vec![location_of(&diagnostic.primary_span, None)])
                .related_locations(related)
                .build()
        })
        .collect();

    let tool_component = sarif::ToolComponent::builder()
        .name("tautwire")
        .version(env!("CARGO_PKG_VERSION"))
        .rules(rules)
        .build();
    let run = sarif::Run::builder()
        .tool(tool_component)
        .results(results)
        .build();
    let payload = sarif::Sarif::builder()
        .version(sarif::Version::V2_1_0.to_string())
        .schema(sarif::SCHEMA_URL)
        .runs(vec![run])
        .build();

    serde_json::to_string_pretty(&payload).context("serializing SARIF")
}
