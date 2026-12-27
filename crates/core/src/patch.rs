//! Surgical byte-range patches (SPEC rule 5): everything outside the
//! change stays byte-for-byte intact. Edits are computed on the
//! original content and applied in descending order.

use std::ops::Range;
use std::path::Path;

use crate::adapters::bind9;
use crate::adapters::compose;
use crate::adapters::nginx;
use crate::ir::{
    DnsRecordType, FileId, IrNode, Span, TlsPathKind, normalize_server_fqdn, normalize_zone_name,
};

#[derive(Debug, Clone, PartialEq)]
pub struct PatchOutcome {
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum PatchError {
    #[error("file is not registered in the analysis: `{}`", rel_path.display())]
    FileNotRegistered { rel_path: std::path::PathBuf },

    #[error("zone `{zone}` was not found")]
    ZoneNotFound { zone: String },

    #[error("no {rtype} record for `{name}` in zone `{zone}`")]
    ZoneRecordNotFound {
        zone: String,
        name: String,
        rtype: DnsRecordType,
    },

    #[error("no nginx server matches `{server_name}`")]
    ServerNotFound { server_name: String },

    #[error("no location `{path}` in server `{server_name}`")]
    LocationNotFound { server_name: String, path: String },

    #[error("service `{service}` was not found in the compose file")]
    ServiceNotFound { service: String },

    #[error("service `{service}` has no image to retag")]
    ServiceHasNoImage { service: String },

    #[error(
        "the target span does not match the parsed value (imprecise layout); refusing to patch blindly"
    )]
    ImpreciseSpan,
}


pub fn set_service_image_tag(
    content: &str,
    service: &str,
    new_tag: &str,
) -> Result<PatchOutcome, PatchError> {
    let parsed = compose::parse_compose(FileId(0), Path::new("compose.yaml"), content);
    let node = parsed.nodes.iter().find_map(|node| match node {
        IrNode::ComposeService {
            name,
            image,
            image_span,
            ..
        } if name == service => image.as_ref().zip(*image_span),
        _ => None,
    });

    let Some((image, span)) = node else {
        let service_exists = parsed.nodes.iter().any(|node| match node {
            IrNode::ComposeService { name, .. } => name == service,
            _ => false,
        });
        return Err(if service_exists {
            PatchError::ServiceHasNoImage {
                service: service.to_owned(),
            }
        } else {
            PatchError::ServiceNotFound {
                service: service.to_owned(),
            }
        });
    };

    let extracted = content
        .get(span.byte_start..span.byte_end)
        .ok_or(PatchError::ImpreciseSpan)?;
    if extracted != image {
        return Err(PatchError::ImpreciseSpan);
    }

    let last_slash = image.rfind('/');
    let tag_colon = image
        .rfind(':')
        .filter(|pos| *pos > last_slash.unwrap_or(0));
    let new_value = match tag_colon {
        Some(pos) => format!("{}:{new_tag}", &image[..pos]),
        None => format!("{image}:{new_tag}"),
    };

    let after = apply_edits(content, vec![(span.byte_start..span.byte_end, new_value)]);
    Ok(PatchOutcome {
        before: content.to_owned(),
        after,
    })
}


pub fn upsert_dns_record(
    content: &str,
    zone: &str,
    name: &str,
    record_type: DnsRecordType,
    value: &str,
    ttl: Option<u32>,
    today: u32,
) -> Result<PatchOutcome, PatchError> {
    let origin = normalize_zone_name(zone);
    let target = record_fqdn(name, &origin);
    let parsed = bind9::parse_zone(FileId(0), Path::new("zone"), content, "");

    let existing = find_record(&parsed, &target, &record_type);

    let mut edits: Vec<(Range<usize>, String)> = Vec::new();

    match existing {
        Some(record) => {
            let line = dns_line(&record.raw_name, ttl, record_type, value);
            edits.push((record.span.byte_start..record.span.byte_end, line));
        }
        None => {
            let line = dns_line(name, ttl, record_type, value);
            let mut tail = String::new();
            if !content.is_empty() && !content.ends_with('\n') {
                tail.push('\n');
            }
            tail.push_str(&line);
            tail.push('\n');
            edits.push((content.len()..content.len(), tail));
        }
    }

    if let Some(edit) = soa_serial_edit(content, &parsed, today) {
        edits.push(edit);
    }

    let after = apply_edits(content, edits);
    Ok(PatchOutcome {
        before: content.to_owned(),
        after,
    })
}

pub fn remove_dns_record(
    content: &str,
    zone: &str,
    name: &str,
    record_type: DnsRecordType,
    today: u32,
) -> Result<PatchOutcome, PatchError> {
    let origin = normalize_zone_name(zone);
    let target = record_fqdn(name, &origin);
    let parsed = bind9::parse_zone(FileId(0), Path::new("zone"), content, "");

    let Some(record) = find_record(&parsed, &target, &record_type) else {
        return Err(PatchError::ZoneRecordNotFound {
            zone: zone.to_owned(),
            name: name.to_owned(),
            rtype: record_type,
        });
    };

    let mut end = record.span.byte_end;
    if end < content.len() && content.as_bytes()[end] == b'\n' {
        end += 1;
    }

    let mut edits = vec![(record.span.byte_start..end, String::new())];
    if let Some(edit) = soa_serial_edit(content, &parsed, today) {
        edits.push(edit);
    }

    let after = apply_edits(content, edits);
    Ok(PatchOutcome {
        before: content.to_owned(),
        after,
    })
}

fn find_record<'a>(
    parsed: &'a crate::adapters::AdapterOutput,
    target: &str,
    record_type: &DnsRecordType,
) -> Option<&'a crate::ir::DnsRecord> {
    parsed.nodes.iter().find_map(|node| match node {
        IrNode::DnsRecord(record) if record.fqdn == target && &record.rtype == record_type => {
            Some(record)
        }
        _ => None,
    })
}

fn record_fqdn(name: &str, origin: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    if lower.ends_with('.') {
        return lower;
    }
    if origin.is_empty() {
        return format!("{lower}.");
    }
    format!("{lower}.{origin}")
}

fn dns_line(name: &str, ttl: Option<u32>, record_type: DnsRecordType, value: &str) -> String {
    match ttl {
        Some(ttl) => format!("{name} {ttl} IN {record_type} {value}"),
        None => format!("{name} IN {record_type} {value}"),
    }
}

fn soa_serial_edit(
    content: &str,
    parsed: &crate::adapters::AdapterOutput,
    today: u32,
) -> Option<(Range<usize>, String)> {
    let soa = parsed.nodes.iter().find_map(|node| match node {
        IrNode::DnsRecord(record) if record.rtype == DnsRecordType::Soa => Some(record),
        _ => None,
    })?;
    let line = content.get(soa.span.byte_start..soa.span.byte_end)?;

    let mut offset = 0usize;
    for token in line.split_inclusive(char::is_whitespace) {
        let trimmed = token.trim_end();
        if trimmed.len() == 10 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            let serial: u64 = trimmed.parse().ok()?;
            let date = (serial / 100) as u32;
            let new_serial = if date == today {
                serial + 1
            } else {
                u64::from(today) * 100 + 1
            };
            let token_start = soa.span.byte_start + offset;
            let token_end = token_start + trimmed.len();
            return Some((token_start..token_end, new_serial.to_string()));
        }
        offset += token.len();
    }
    None
}


struct NginxTarget {
    span: Span,
    cert: Option<Span>,
    key: Option<Span>,
    location: Option<Span>,
    proxy_pass: Option<Span>,
}

fn locate_server(content: &str, server_name: &str, path: Option<&str>) -> Option<NginxTarget> {
    let wanted = normalize_server_fqdn(server_name);
    let parsed = nginx::parse_nginx(FileId(0), Path::new("site.conf"), content);

    let server_span = parsed.nodes.iter().find_map(|node| match node {
        IrNode::NginxServer {
            server_names, span, ..
        } if server_names.contains(&wanted) => Some(*span),
        _ => None,
    })?;
    let within = |span: &Span| {
        span.file_id == server_span.file_id
            && span.byte_start >= server_span.byte_start
            && span.byte_end <= server_span.byte_end
    };

    let mut cert = None;
    let mut key = None;
    for node in &parsed.nodes {
        if let IrNode::TlsCertPath { kind, span, .. } = node
            && within(span)
        {
            match kind {
                TlsPathKind::Cert => cert = Some(*span),
                TlsPathKind::Key => key = Some(*span),
            }
        }
    }

    let mut location = None;
    let mut proxy_pass = None;
    if let Some(path) = path {
        for node in &parsed.nodes {
            if let IrNode::NginxLocation {
                path: node_path,
                proxy_pass: target,
                span,
                ..
            } = node
                && node_path == path
                && within(span)
            {
                location = Some(*span);
                proxy_pass = target.as_ref().map(|target| target.span);
                break;
            }
        }
    }

    Some(NginxTarget {
        span: server_span,
        cert,
        key,
        location,
        proxy_pass,
    })
}

pub fn upsert_proxy_route(
    content: &str,
    server_name: &str,
    path: &str,
    target: &str,
    tls_cert: Option<&str>,
) -> Result<PatchOutcome, PatchError> {
    let Some(target_info) = locate_server(content, server_name, Some(path)) else {
        return Err(PatchError::ServerNotFound {
            server_name: server_name.to_owned(),
        });
    };

    let mut edits: Vec<(Range<usize>, String)> = Vec::new();

    match (target_info.location, target_info.proxy_pass) {
        (Some(_), Some(proxy_span)) => {
            edits.push((
                proxy_span.byte_start..proxy_span.byte_end,
                target.to_owned(),
            ));
        }
        (Some(location_span), None) => {
            let indent = closing_brace_indent(content, location_span);
            let text = format!("{indent}    proxy_pass {target};");
            let (range, insert) = insert_before_closing_brace(content, location_span, &text);
            edits.push((range, insert));
        }
        (None, _) => {
            let indent = closing_brace_indent(content, target_info.span);
            let text = format!(
                "{indent}    location {path} {{\n{indent}        proxy_pass {target};\n{indent}    }}"
            );
            let (range, insert) = insert_before_closing_brace(content, target_info.span, &text);
            edits.push((range, insert));
        }
    }

    if let Some(cert) = tls_cert {
        let key = derive_key_path(cert);
        match target_info.cert {
            Some(span) => edits.push(arg_edit(content, span, cert)),
            None => {
                let indent = closing_brace_indent(content, target_info.span);
                let text = format!("{indent}    ssl_certificate {cert};");
                let (range, insert) = insert_before_closing_brace(content, target_info.span, &text);
                edits.push((range, insert));
            }
        }
        match target_info.key {
            Some(span) => edits.push(arg_edit(content, span, &key)),
            None => {
                let indent = closing_brace_indent(content, target_info.span);
                let text = format!("{indent}    ssl_certificate_key {key};");
                let (range, insert) = insert_before_closing_brace(content, target_info.span, &text);
                edits.push((range, insert));
            }
        }
    }

    let after = apply_edits(content, edits);
    Ok(PatchOutcome {
        before: content.to_owned(),
        after,
    })
}

pub fn remove_proxy_route(
    content: &str,
    server_name: &str,
    path: &str,
) -> Result<PatchOutcome, PatchError> {
    let Some(target_info) = locate_server(content, server_name, Some(path)) else {
        return Err(PatchError::ServerNotFound {
            server_name: server_name.to_owned(),
        });
    };
    let Some(location_span) = target_info.location else {
        return Err(PatchError::LocationNotFound {
            server_name: server_name.to_owned(),
            path: path.to_owned(),
        });
    };

    let block = content
        .get(location_span.byte_start..location_span.byte_end)
        .ok_or(PatchError::ImpreciseSpan)?;
    let lines: Vec<&str> = block.lines().collect();
    let body_directives = if lines.len() >= 2 {
        lines[1..lines.len() - 1]
            .iter()
            .filter(|line| {
                let trimmed = line.trim();
                !trimmed.is_empty() && !trimmed.starts_with('#')
            })
            .count()
    } else {
        0
    };

    let removal = if body_directives <= 1 && target_info.proxy_pass.is_some() {
        line_start(content, location_span.byte_start)
            ..trailing_newline_end(content, location_span.byte_end)
    } else {
        let Some(proxy_span) = target_info.proxy_pass else {
            return Err(PatchError::LocationNotFound {
                server_name: server_name.to_owned(),
                path: path.to_owned(),
            });
        };
        line_start(content, proxy_span.byte_start)
            ..trailing_newline_end(content, proxy_span.byte_end)
    };

    let after = apply_edits(content, vec![(removal, String::new())]);
    Ok(PatchOutcome {
        before: content.to_owned(),
        after,
    })
}

fn arg_edit(content: &str, directive_span: Span, new_value: &str) -> (Range<usize>, String) {
    if let Some(range) = directive_arg_range(content, directive_span) {
        return (range, new_value.to_owned());
    }
    (
        directive_span.byte_start..directive_span.byte_end,
        format!("ssl_certificate {new_value};"),
    )
}

fn directive_arg_range(content: &str, directive_span: Span) -> Option<Range<usize>> {
    let text = content.get(directive_span.byte_start..directive_span.byte_end)?;
    let name_len = text.find(char::is_whitespace)?;
    let rest_start = name_len;
    let rest = text[rest_start..].trim_start();
    let arg_len = rest.find(';').unwrap_or(rest.len());
    let arg = rest[..arg_len].trim_end();
    let leading_ws = text[rest_start..].len() - text[rest_start..].trim_start().len();
    let start = directive_span.byte_start + rest_start + leading_ws;
    let end = start + arg.len();
    Some(start..end)
}

fn derive_key_path(cert: &str) -> String {
    let trimmed = cert.trim();
    match trimmed.rsplit_once('.') {
        Some((stem, _)) => format!("{stem}.key"),
        None => format!("{trimmed}.key"),
    }
}

fn closing_brace_offset(content: &str, block: Span) -> usize {
    let bytes = content.as_bytes();
    let mut idx = block.byte_end.min(content.len());
    while idx > block.byte_start {
        idx -= 1;
        if bytes[idx] == b'}' {
            return idx;
        }
    }
    block.byte_end
}

fn closing_brace_indent(content: &str, block: Span) -> String {
    let brace = closing_brace_offset(content, block);
    let start = line_start(content, brace);
    let indent = &content[start..brace];
    if indent.chars().all(|c| c == ' ' || c == '\t') {
        indent.to_owned()
    } else {
        String::new()
    }
}

fn insert_before_closing_brace(content: &str, block: Span, text: &str) -> (Range<usize>, String) {
    let brace = closing_brace_offset(content, block);
    let mut insert = String::new();
    if !text.is_empty() {
        insert.push_str(text);
        insert.push('\n');
    }
    (brace..brace, insert)
}

fn line_start(content: &str, offset: usize) -> usize {
    let bytes = content.as_bytes();
    let mut idx = offset.min(content.len());
    while idx > 0 && bytes[idx - 1] != b'\n' {
        idx -= 1;
    }
    idx
}

fn trailing_newline_end(content: &str, offset: usize) -> usize {
    let mut end = offset.min(content.len());
    if end < content.len() && content.as_bytes()[end] == b'\n' {
        end += 1;
    }
    end
}


fn apply_edits(content: &str, mut edits: Vec<(Range<usize>, String)>) -> String {
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    let mut out = content.to_owned();
    for (range, text) in edits {
        if range.start <= range.end && range.end <= out.len() {
            out.replace_range(range, &text);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMPOSE: &str = "# header comment\nservices:\n  # internal note\n  backend:\n    image: lab/backend:0.3.1\n    ports:\n      - \"127.0.0.1:3000:3000\"\n";

    const ZONE: &str = "; zone header\n$ORIGIN lab.local.\n$TTL 300\n@ IN SOA ns1.lab.local. hostmaster.lab.local. 2026010102 3600 1800 604800 300\n@ IN NS ns1.lab.local.\n; the good record\napi IN A 10.10.0.10\n";

    const NGINX: &str = "# site header\nserver {\n    listen 443 ssl;\n    server_name api.lab.local;\n\n    location /api {\n        # proxy note\n        proxy_pass http://backend:3000;\n    }\n\n    location / {\n        proxy_pass http://127.0.0.1:3000;\n        # keep me\n    }\n}\n";


    #[test]
    fn compose_retag_preserves_comments_and_format() {
        let outcome = set_service_image_tag(COMPOSE, "backend", "0.9.0").unwrap();
        assert_eq!(outcome.before, COMPOSE);
        assert!(outcome.after.contains("lab/backend:0.9.0"));
        assert!(!outcome.after.contains("0.3.1"));
        assert!(outcome.after.contains("# header comment"));
        assert!(outcome.after.contains("# internal note"));
        assert!(
            outcome
                .after
                .lines()
                .filter(|l| !l.contains("0.9.0"))
                .eq(COMPOSE.lines().filter(|l| !l.contains("0.3.1")))
        );
    }

    #[test]
    fn compose_retag_image_without_tag_appends() {
        let compose = "services:\n  web:\n    image: nginx\n";
        let outcome = set_service_image_tag(compose, "web", "1.27").unwrap();
        assert!(outcome.after.contains("image: nginx:1.27"));
    }

    #[test]
    fn compose_retag_unknown_service_fails() {
        let error = set_service_image_tag(COMPOSE, "ghost", "1.0").unwrap_err();
        assert!(matches!(error, PatchError::ServiceNotFound { .. }));
    }

    #[test]
    fn compose_retag_registry_with_port_keeps_port() {
        let compose = "services:\n  web:\n    image: registry.internal:5000/web\n";
        let outcome = set_service_image_tag(compose, "web", "2.0").unwrap();
        assert!(
            outcome
                .after
                .contains("image: registry.internal:5000/web:2.0")
        );
    }


    #[test]
    fn dns_upsert_update_replaces_only_the_record_line() {
        let outcome = upsert_dns_record(
            ZONE,
            "lab.local.",
            "api",
            DnsRecordType::A,
            "10.10.0.99",
            Some(600),
            20261227,
        )
        .unwrap();
        assert!(outcome.after.contains("api 600 IN A 10.10.0.99"));
        assert!(!outcome.after.contains("10.10.0.10"));
        assert!(outcome.after.contains("; zone header"));
        assert!(outcome.after.contains("; the good record"));
        assert!(outcome.after.contains(&format!("{} 3600", 2026122701u64)));
    }

    #[test]
    fn dns_upsert_insert_appends_absolute_fqdn() {
        let outcome = upsert_dns_record(
            ZONE,
            "lab.local.",
            "www.lab.local",
            DnsRecordType::Cname,
            "api.lab.local.",
            None,
            20261227,
        )
        .unwrap();
        assert!(
            outcome
                .after
                .trim_end()
                .ends_with("www.lab.local IN CNAME api.lab.local.")
        );
        assert!(
            outcome
                .after
                .contains("; the good record\napi IN A 10.10.0.10")
        );
    }

    #[test]
    fn dns_upsert_same_day_serial_increments_by_one() {
        let zone = "$ORIGIN l.\n@ IN SOA a. b. 2026122799 1 1 1 1\n";
        let outcome = upsert_dns_record(
            zone,
            "l.",
            "x",
            DnsRecordType::A,
            "10.0.0.1",
            None,
            20261227,
        )
        .unwrap();
        assert!(outcome.after.contains("2026122800"));
    }

    #[test]
    fn dns_remove_deletes_the_logical_line_and_bumps_serial() {
        let outcome =
            remove_dns_record(ZONE, "lab.local.", "api", DnsRecordType::A, 20261227).unwrap();
        assert!(!outcome.after.contains("10.10.0.10"));
        assert!(outcome.after.contains("; the good record"));
        assert!(outcome.after.contains("NS ns1.lab.local."));
        assert!(outcome.after.contains("2026122701"));
    }

    #[test]
    fn dns_remove_missing_record_fails() {
        let error =
            remove_dns_record(ZONE, "lab.local.", "ghost", DnsRecordType::A, 20261227).unwrap_err();
        assert!(matches!(error, PatchError::ZoneRecordNotFound { .. }));
    }


    #[test]
    fn nginx_upsert_existing_route_replaces_only_the_target() {
        let outcome =
            upsert_proxy_route(NGINX, "api.lab.local", "/api", "http://backend:4000", None)
                .unwrap();
        assert!(outcome.after.contains("proxy_pass http://backend:4000;"));
        assert!(!outcome.after.contains("backend:3000"));
        assert!(outcome.after.contains("# proxy note"));
        assert!(outcome.after.contains("# keep me"));
        assert!(outcome.after.contains("http://127.0.0.1:3000"));
        assert!(outcome.after.contains("# site header"));
    }

    #[test]
    fn nginx_upsert_new_location_inserts_block_with_indentation() {
        let outcome =
            upsert_proxy_route(NGINX, "api.lab.local", "/new", "http://x:1", None).unwrap();
        assert!(
            outcome
                .after
                .contains("    location /new {\n        proxy_pass http://x:1;\n    }")
        );
        assert!(outcome.after.contains("# site header"));
        assert!(outcome.after.contains("proxy_pass http://backend:3000;"));
    }

    #[test]
    fn nginx_upsert_tls_cert_updates_both_directives() {
        let conf = "server {\n    listen 443 ssl;\n    server_name a.b;\n    ssl_certificate /etc/nginx/certs/old.crt;\n    ssl_certificate_key /etc/nginx/certs/old.key;\n    location / { proxy_pass http://127.0.0.1:1; }\n}\n";
        let outcome = upsert_proxy_route(
            conf,
            "a.b",
            "/",
            "http://y:2",
            Some("/etc/nginx/certs/new.crt"),
        )
        .unwrap();
        assert!(
            outcome
                .after
                .contains("ssl_certificate /etc/nginx/certs/new.crt;")
        );
        assert!(
            outcome
                .after
                .contains("ssl_certificate_key /etc/nginx/certs/new.key;")
        );
        assert!(!outcome.after.contains("old.crt"));
    }

    #[test]
    fn nginx_upsert_tls_cert_inserts_when_missing() {
        let outcome = upsert_proxy_route(
            NGINX,
            "api.lab.local",
            "/api",
            "http://backend:3000",
            Some("/etc/nginx/certs/lab.crt"),
        )
        .unwrap();
        assert!(
            outcome
                .after
                .contains("ssl_certificate /etc/nginx/certs/lab.crt;")
        );
        assert!(
            outcome
                .after
                .contains("ssl_certificate_key /etc/nginx/certs/lab.key;")
        );
    }

    #[test]
    fn nginx_remove_only_proxy_block_removes_whole_block() {
        let outcome = remove_proxy_route(NGINX, "api.lab.local", "/api").unwrap();
        assert!(!outcome.after.contains("location /api"));
        assert!(!outcome.after.contains("backend:3000"));
        assert!(outcome.after.contains("location /"));
    }

    #[test]
    fn nginx_remove_block_with_extra_directives_keeps_the_block() {
        let conf = "server {\n    server_name a.b;\n    location / {\n        proxy_pass http://127.0.0.1:1;\n        root /var/www;\n    }\n}\n";
        let outcome = remove_proxy_route(conf, "a.b", "/").unwrap();
        assert!(outcome.after.contains("location /"));
        assert!(outcome.after.contains("root /var/www;"));
        assert!(!outcome.after.contains("proxy_pass"));
    }

    #[test]
    fn nginx_unknown_server_fails() {
        let error =
            upsert_proxy_route(NGINX, "ghost.example", "/x", "http://y:1", None).unwrap_err();
        assert!(matches!(error, PatchError::ServerNotFound { .. }));
        let error = remove_proxy_route(NGINX, "api.lab.local", "/ghost").unwrap_err();
        assert!(matches!(error, PatchError::LocationNotFound { .. }));
    }
}
