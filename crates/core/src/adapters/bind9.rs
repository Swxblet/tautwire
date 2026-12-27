//! BIND9 adapter over hornet-bind9. The AST exposes no positions, so
//! spans come from a logical-line scan; the miette-backed hornet Error
//! never leaves this module.

use std::path::{Path, PathBuf};

use hornet_bind9::ast::named_conf::{Statement, ZoneStmt};
use hornet_bind9::ast::zone_file::{Entry, RData};
use hornet_bind9::{parse_named_conf_source, parse_zone_file_source};

use crate::adapters::AdapterOutput;
use crate::ir::{
    Diagnostic, DiagnosticCode, DiagnosticKind, DnsRecord, DnsRecordType, FileId, IrNode,
    ParserKind, Severity, SourceRegistry, Span,
};

pub fn parse_named_conf(
    file_id: FileId,
    rel_path: &Path,
    content: &str,
    registry: &SourceRegistry,
) -> AdapterOutput {
    let _ = rel_path;
    let mut out = AdapterOutput::new();
    let source_name = registry
        .path(file_id)
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    let conf = match parse_named_conf_source(&source_name, content) {
        Ok(conf) => conf,
        Err(error) => {
            out.diagnostics.push(parse_error_diagnostic(
                file_id,
                content,
                ParserKind::BindConf,
                error_message(&error),
            ));
            return out;
        }
    };

    let zone_lines = zone_statement_lines(content);
    let mut line_cursor = 0usize;

    for statement in &conf.statements {
        if let Statement::Zone(zone) = statement {
            let span = match zone_lines.get(line_cursor) {
                Some(line) => Span::for_line(file_id, content, *line)
                    .unwrap_or_else(|| Span::new(file_id, 0, 1, *line)),
                None => Span::new(file_id, 0, 1, 1),
            };
            line_cursor += 1;
            out.push_node(IrNode::DnsZone {
                origin: normalize_origin(&zone.name),
                file_path: zone_file_path(zone, file_id, registry),
                span,
            });
        }
    }
    out
}

pub fn parse_zone(
    file_id: FileId,
    rel_path: &Path,
    content: &str,
    initial_origin: &str,
) -> AdapterOutput {
    let _ = rel_path;
    let mut out = AdapterOutput::new();
    let source_name = rel_path.to_string_lossy().into_owned();
    let zone = match parse_zone_file_source(&source_name, content) {
        Ok(zone) => zone,
        Err(error) => {
            out.diagnostics.push(parse_error_diagnostic(
                file_id,
                content,
                ParserKind::BindZone,
                error_message(&error),
            ));
            return out;
        }
    };

    let mut spans = LogicalSpans::new(file_id, content);
    let mut origin = normalize_origin(initial_origin);
    let mut default_ttl: Option<u32> = None;
    let mut current_name: Option<String> = None;

    for entry in &zone.entries {
        match entry {
            Entry::Origin(name) => {
                let _ = spans.next();
                origin = normalize_origin(&name.0);
            }
            Entry::Ttl(ttl) => {
                let _ = spans.next();
                default_ttl = Some(*ttl);
            }
            Entry::Include { .. } => {
                let _ = spans.next();
            }
            Entry::Generate(_) => {
                let _ = spans.next();
            }
            Entry::Blank => {}
            Entry::Record(record) => {
                let span = spans.next();
                if let Some(name) = &record.name {
                    current_name = Some(name.0.clone());
                }
                let raw_name = match &record.name {
                    Some(name) => name.0.clone(),
                    None => current_name.clone().unwrap_or_default(),
                };
                let (fqdn, suspect) = normalize_fqdn(&raw_name, &origin);
                let rtype_raw = record.rdata.rtype();
                let rtype = DnsRecordType::parse(rtype_raw)
                    .unwrap_or_else(|| DnsRecordType::Other(rtype_raw.to_owned()));
                out.push_node(IrNode::DnsRecord(DnsRecord {
                    zone_origin: origin.clone(),
                    raw_name,
                    fqdn,
                    rtype,
                    value: format_rdata(&record.rdata),
                    ttl: record.ttl.or(default_ttl),
                    missing_trailing_dot_suspect: suspect,
                    span,
                }));
            }
        }
    }
    out
}


struct LogicalSpans {
    file_id: FileId,
    lines: Vec<(usize, usize, usize)>,
    cursor: usize,
    last: Option<Span>,
}

impl LogicalSpans {
    fn new(file_id: FileId, content: &str) -> Self {
        Self {
            file_id,
            lines: scan_logical_lines(content),
            cursor: 0,
            last: None,
        }
    }

    fn next(&mut self) -> Span {
        let span = match self.lines.get(self.cursor) {
            Some((line, start, end)) => {
                self.cursor += 1;
                Some(Span::new(self.file_id, *start, *end, *line))
            }
            None => self.last,
        };
        span.unwrap_or_else(|| Span::new(self.file_id, 0, 1, 1))
    }
}

fn scan_logical_lines(content: &str) -> Vec<(usize, usize, usize)> {
    let mut result = Vec::new();
    let mut offset = 0usize;
    let mut line_no = 0usize;
    let mut current: Option<(usize, usize, usize)> = None;
    let mut depth = 0usize;

    for raw_line in content.split('\n') {
        line_no += 1;
        let effective = cut_zone_comment(raw_line).trim_end();
        let leading = effective.len() - effective.trim_start().len();
        let has_content = !effective.trim_start().is_empty();
        let opens = effective.matches('(').count();
        let closes = effective.matches(')').count();

        if has_content {
            match &mut current {
                None => current = Some((line_no, offset + leading, offset + effective.len())),
                Some((_, _, end)) => *end = offset + effective.len(),
            }
        }
        if current.is_some() {
            depth = (depth + opens).saturating_sub(closes);
            if depth == 0
                && let Some(entry) = current.take()
            {
                result.push(entry);
            }
        }
        offset += raw_line.len() + 1;
    }
    if let Some(entry) = current.take() {
        result.push(entry);
    }
    result
}

fn cut_zone_comment(raw_line: &str) -> &str {
    let bytes = raw_line.as_bytes();
    let mut in_quote = false;
    for (idx, byte) in bytes.iter().enumerate() {
        match byte {
            b'"' => in_quote = !in_quote,
            b';' if !in_quote => return &raw_line[..idx],
            _ => {}
        }
    }
    raw_line
}


fn normalize_origin(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "@" {
        return String::new();
    }
    if lower.ends_with('.') {
        lower
    } else {
        format!("{lower}.")
    }
}

fn normalize_fqdn(raw: &str, origin: &str) -> (String, bool) {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() {
        return (origin.to_owned(), false);
    }
    if name == "@" {
        return (origin.to_owned(), false);
    }
    if name.ends_with('.') {
        return (name, false);
    }
    let fqdn = if origin.is_empty() {
        format!("{name}.")
    } else {
        format!("{name}.{origin}")
    };
    let origin_base = origin.trim_end_matches('.');
    let suspect = !origin_base.is_empty()
        && (name == origin_base || name.ends_with(&format!(".{origin_base}")));
    (fqdn, suspect)
}


fn format_rdata(rdata: &RData) -> String {
    match rdata {
        RData::A(addr) => addr.to_string(),
        RData::Aaaa(addr) => addr.to_string(),
        RData::Ns(name) | RData::Cname(name) | RData::Ptr(name) => name.0.clone(),
        RData::Soa(data) => format!("{} {}", data.mname.0, data.rname.0),
        RData::Mx(data) => format!("{} {}", data.preference, data.exchange.0),
        RData::Srv(data) => {
            format!(
                "{} {} {} {}",
                data.priority, data.weight, data.port, data.target.0
            )
        }
        RData::Caa(data) => format!("{} {} {}", data.flags, data.tag, data.value),
        RData::Txt(parts) => parts.join(" "),
        RData::Hinfo { cpu, os } => format!("{cpu} {os}"),
        RData::Unknown { data, .. } => data.clone(),
        other => {
            // sensibles.
            format!("{:?}", other.rtype())
        }
    }
}


fn zone_file_path(zone: &ZoneStmt, from: FileId, registry: &SourceRegistry) -> PathBuf {
    let Some(raw) = zone.options.file.as_deref() else {
        return PathBuf::new();
    };
    if let Some((_, rel)) = registry.resolve_reference(from, raw) {
        return rel;
    }
    if let Some(rel) = SourceRegistry::re_root(raw) {
        return rel;
    }
    PathBuf::from(raw)
}

fn zone_statement_lines(content: &str) -> Vec<usize> {
    content
        .lines()
        .enumerate()
        .filter(|(_, line)| line.trim_start().starts_with("zone "))
        .map(|(idx, _)| idx + 1)
        .collect()
}

fn error_message(error: &hornet_bind9::Error) -> String {
    match error {
        hornet_bind9::Error::Parse { message, .. } => message.clone(),
        other => other.to_string(),
    }
}

fn parse_error_diagnostic(
    file_id: FileId,
    content: &str,
    parser: ParserKind,
    message: String,
) -> Diagnostic {
    let span = Span::for_line(file_id, content, 1).unwrap_or_else(|| Span::new(file_id, 0, 1, 1));
    Diagnostic::new(
        DiagnosticCode::Parse001,
        Severity::Error,
        DiagnosticKind::Syntax { parser, message },
        span,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_fqdn_relative_appends_origin() {
        let (fqdn, suspect) = normalize_fqdn("api", "lab.local.");
        assert_eq!(fqdn, "api.lab.local.");
        assert!(!suspect);
    }

    #[test]
    fn normalize_fqdn_at_is_origin() {
        let (fqdn, suspect) = normalize_fqdn("@", "lab.local.");
        assert_eq!(fqdn, "lab.local.");
        assert!(!suspect);
    }

    #[test]
    fn normalize_fqdn_absolute_stays() {
        let (fqdn, suspect) = normalize_fqdn("Srv.Example.COM.", "lab.local.");
        assert_eq!(fqdn, "srv.example.com.");
        assert!(!suspect);
    }

    #[test]
    fn normalize_fqdn_missing_trailing_dot_is_suspect() {
        let (fqdn, suspect) = normalize_fqdn("api.lab.local", "lab.local.");
        assert_eq!(fqdn, "api.lab.local.lab.local.");
        assert!(suspect);
    }

    #[test]
    fn normalize_fqdn_origin_base_alone_is_suspect() {
        let (fqdn, suspect) = normalize_fqdn("lab.local", "lab.local.");
        assert_eq!(fqdn, "lab.local.lab.local.");
        assert!(suspect);
    }

    #[test]
    fn normalize_fqdn_empty_origin_absolute_fallback() {
        let (fqdn, suspect) = normalize_fqdn("host", "");
        assert_eq!(fqdn, "host.");
        assert!(!suspect);
    }

    #[test]
    fn logical_lines_merge_parenthesized_soa() {
        let content = "; header\n$ORIGIN lab.local.\n\
            @ IN SOA ns1.lab.local. hostmaster.lab.local. (\n\
            2026010101 ; serial\n\
            3600 ; refresh\n\
            300 ) ; negative\n\
            \n\
            api IN A 10.10.0.10\n";
        let lines = scan_logical_lines(content);
        assert_eq!(lines.len(), 3, "lines: {lines:?}");
        assert_eq!(lines[0].0, 2); // $ORIGIN
        assert_eq!(lines[1].0, 3);
        assert!(
            content[lines[1].1..lines[1].2].ends_with("300 )"),
            "SOA span must cover the whole record: {:?}",
            &content[lines[1].1..lines[1].2]
        );
        assert_eq!(lines[2].0, 8); // registro api
    }

    #[test]
    fn zone_parse_extracts_records_with_suspect() {
        let content = "$ORIGIN lab.local.\n$TTL 300\n\
            @ IN SOA ns1.lab.local. hostmaster.lab.local. 2026010101 3600 1800 604800 300\n\
            @ IN NS ns1.lab.local.\n\
            ns1 IN A 10.10.0.53\n\
            api.lab.local IN A 10.10.0.10\n";
        let out = parse_zone(FileId(0), Path::new("bind/zones/db.test"), content, "");
        let records: Vec<&DnsRecord> = out
            .nodes
            .iter()
            .filter_map(|node| match node {
                IrNode::DnsRecord(record) => Some(record),
                _ => None,
            })
            .collect();
        assert_eq!(records.len(), 4);
        assert_eq!(records[2].fqdn, "ns1.lab.local.");
        assert_eq!(records[2].span.line, 5);
        assert_eq!(records[3].raw_name, "api.lab.local");
        assert_eq!(records[3].fqdn, "api.lab.local.lab.local.");
        assert!(records[3].missing_trailing_dot_suspect);
        assert_eq!(records[2].ttl, Some(300));
    }

    #[test]
    fn named_conf_parse_extracts_zones() {
        let content = "// comment\noptions { directory \"/var/cache/bind\"; };\n\
            zone \"lab.local\" { type master; file \"/etc/bind/zones/db.lab.local\"; };\n";
        let mut registry = SourceRegistry::default();
        registry.register(PathBuf::from("bind/named.conf"), content.to_owned());
        registry.register(
            PathBuf::from("bind/zones/db.lab.local"),
            "$ORIGIN lab.local.\n".to_owned(),
        );
        let out = parse_named_conf(FileId(0), Path::new("bind/named.conf"), content, &registry);
        match &out.nodes[0] {
            IrNode::DnsZone {
                origin,
                file_path,
                span,
            } => {
                assert_eq!(origin, "lab.local.");
                assert_eq!(file_path, &PathBuf::from("bind/zones/db.lab.local"));
                assert_eq!(span.line, 3);
            }
            other => panic!("expected DnsZone, got {other:?}"),
        }
    }

    #[test]
    fn zone_syntax_error_becomes_parse_001() {
        let out = parse_zone(FileId(0), Path::new("z"), "$BOGUS nonsense\n", "");
        assert_eq!(out.diagnostics.len(), 1, "diags: {:?}", out.diagnostics);
        assert_eq!(out.diagnostics[0].code.as_str(), "PARSE-001");
        match &out.diagnostics[0].kind {
            DiagnosticKind::Syntax { parser, .. } => {
                assert_eq!(*parser, ParserKind::BindZone);
            }
            other => panic!("unexpected kind: {other:?}"),
        }
    }
}
