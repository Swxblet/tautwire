//! Manual .env line parser with exact per-variable spans (dotenvy
//! exposes no line numbers).

use std::path::Path;

use crate::adapters::AdapterOutput;
use crate::ir::{EnvVar, FileId, IrNode, Span};

pub fn parse_env(file_id: FileId, rel_path: &Path, content: &str) -> AdapterOutput {
    let mut out = AdapterOutput::new();
    let mut offset = 0usize;

    for (idx, raw_line) in content.split('\n').enumerate() {
        let line_no = idx + 1;
        let effective = cut_comment(raw_line);
        let leading = effective.len() - effective.trim_start().len();
        let body = effective[leading..].trim_end();
        if let Some(entry) = parse_entry(body) {
            let byte_start = offset + leading + entry.key_offset;
            let byte_end = offset + leading + body.len();
            let span = Span::new(file_id, byte_start, byte_end, line_no).with_col(leading + 1);
            out.push_node(IrNode::EnvVar(EnvVar {
                name: entry.name,
                defined_in: rel_path.to_path_buf(),
                has_value: entry.has_value,
                span,
            }));
        }
        offset += raw_line.len() + 1;
    }
    out
}

struct EnvEntry {
    name: String,
    has_value: bool,
    key_offset: usize,
}

fn parse_entry(body: &str) -> Option<EnvEntry> {
    let rest = match body.strip_prefix("export ") {
        Some(stripped) => stripped.trim_start(),
        None => body,
    };
    if rest.is_empty() {
        return None;
    }
    let key_offset = body.len() - rest.len();
    let eq = rest.find('=')?;
    let name = rest[..eq].trim_end();
    if name.is_empty() || !name.bytes().all(is_key_byte) {
        return None;
    }
    let value = rest[eq + 1..].trim();
    let has_value = !unquote(value).is_empty();
    Some(EnvEntry {
        name: name.to_owned(),
        has_value,
        key_offset,
    })
}

fn cut_comment(raw_line: &str) -> &str {
    let bytes = raw_line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (idx, byte) in bytes.iter().enumerate() {
        match byte {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => return &raw_line[..idx],
            _ => {}
        }
    }
    raw_line
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn unquote(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let first = bytes[0];
        let last = bytes[trimmed.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return &trimmed[1..trimmed.len() - 1];
        }
    }
    trimmed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_entries_with_exact_spans() {
        let content = "# header\nCOMPOSE_PROJECT_NAME=lab\n\nDB_PASS=secret\n";
        let out = parse_env(FileId(0), Path::new(".env"), content);
        let vars: Vec<&EnvVar> = out
            .nodes
            .iter()
            .filter_map(|node| match node {
                IrNode::EnvVar(var) => Some(var),
                _ => None,
            })
            .collect();
        assert_eq!(vars.len(), 2);
        assert_eq!(vars[0].name, "COMPOSE_PROJECT_NAME");
        assert!(vars[0].has_value);
        assert_eq!(vars[0].span.line, 2);
        assert_eq!(
            &content[vars[0].span.byte_start..vars[0].span.byte_end],
            "COMPOSE_PROJECT_NAME=lab"
        );
        assert_eq!(vars[1].name, "DB_PASS");
    }

    #[test]
    fn supports_export_prefix_comments_and_quotes() {
        let content = "export DB_HOST=db.lab.local # inline comment\nEMPTY=\nQUOTED=\"\" \n";
        let out = parse_env(FileId(0), Path::new(".env"), content);
        let vars: Vec<&EnvVar> = out
            .nodes
            .iter()
            .filter_map(|node| match node {
                IrNode::EnvVar(var) => Some(var),
                _ => None,
            })
            .collect();
        assert_eq!(vars.len(), 3);
        assert_eq!(vars[0].name, "DB_HOST");
        assert!(vars[0].has_value);
        assert_eq!(vars[1].name, "EMPTY");
        assert!(!vars[1].has_value);
        assert_eq!(vars[2].name, "QUOTED");
        assert!(!vars[2].has_value);
    }

    #[test]
    fn hash_inside_quotes_is_not_a_comment() {
        let content = "TOKEN=\"abc#def\"\nBARE=abc#def\n";
        let out = parse_env(FileId(0), Path::new(".env"), content);
        let vars: Vec<&EnvVar> = out
            .nodes
            .iter()
            .filter_map(|node| match node {
                IrNode::EnvVar(var) => Some(var),
                _ => None,
            })
            .collect();
        assert_eq!(vars.len(), 2);
        assert_eq!(
            &content[vars[0].span.byte_start..vars[0].span.byte_end],
            "TOKEN=\"abc#def\""
        );
        assert_eq!(
            &content[vars[1].span.byte_start..vars[1].span.byte_end],
            "BARE=abc"
        );
    }

    #[test]
    fn malformed_lines_are_skipped_silently() {
        let content = "not an assignment\n=NOKEY\n123=BAD-KEY? no\nOK=1\n";
        let out = parse_env(FileId(0), Path::new(".env"), content);
        let vars: Vec<&EnvVar> = out
            .nodes
            .iter()
            .filter_map(|node| match node {
                IrNode::EnvVar(var) => Some(var),
                _ => None,
            })
            .collect();
        assert_eq!(vars.len(), 2);
        assert_eq!(vars[0].name, "123");
        assert_eq!(vars[1].name, "OK");
    }
}
