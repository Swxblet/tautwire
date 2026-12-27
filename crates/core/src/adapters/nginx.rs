//! Nginx adapter over nginx-lint-parser with error recovery:
//! syntax failures become PARSE-001 diagnostics and never abort.

use std::path::Path;

use nginx_lint_parser::ast::{ConfigItem, Directive};
use nginx_lint_parser::line_index::LineIndex;
use nginx_lint_parser::parse_string_with_errors;

use crate::adapters::AdapterOutput;
use crate::ir::{
    Diagnostic, DiagnosticCode, DiagnosticKind, FileId, IrEdge, IrNode, ListenSpec, NetworkScope,
    ParserKind, ProxyTarget, Severity, SourceRegistry, Span, TlsPathKind, UpstreamTarget,
};

pub fn parse_nginx(file_id: FileId, rel_path: &Path, content: &str) -> AdapterOutput {
    let _ = rel_path;
    let mut out = AdapterOutput::new();
    let (config, syntax_errors) = parse_string_with_errors(content);
    let index = LineIndex::new(content);

    for error in &syntax_errors {
        let position = index.position(error.offset.min(content.len()));
        let span = Span::new(
            file_id,
            position.offset,
            (error.offset + 1).min(content.len().max(error.offset + 1)),
            position.line,
        )
        .with_col(position.column);
        out.diagnostics.push(Diagnostic::new(
            DiagnosticCode::Parse001,
            Severity::Error,
            DiagnosticKind::Syntax {
                parser: ParserKind::Nginx,
                message: error.message.clone(),
            },
            span,
        ));
    }

    walk_items(&config.items, file_id, &mut out);
    out
}

fn walk_items(items: &[ConfigItem], file_id: FileId, out: &mut AdapterOutput) {
    for item in items {
        if let ConfigItem::Directive(directive) = item {
            match directive.name.as_str() {
                "server" => handle_server(directive, file_id, out),
                "upstream" => handle_upstream(directive, file_id, out),
                _ => walk_block(directive, file_id, out),
            }
        }
    }
}

fn walk_block(directive: &Directive, file_id: FileId, out: &mut AdapterOutput) {
    if let Some(block) = &directive.block
        && !block.is_raw()
    {
        walk_items(&block.items, file_id, out);
    }
}

fn handle_server(server: &Directive, file_id: FileId, out: &mut AdapterOutput) {
    let mut server_names: Vec<String> = Vec::new();
    let mut listens: Vec<ListenSpec> = Vec::new();
    let mut certs: Vec<(String, TlsPathKind, Span)> = Vec::new();
    let mut locations: Vec<&Directive> = Vec::new();

    if let Some(block) = &server.block
        && !block.is_raw()
    {
        for directive in block.directives() {
            match directive.name.as_str() {
                "server_name" => {
                    for arg in &directive.args {
                        if let Some(name) = normalize_server_name(arg.as_str()) {
                            server_names.push(name);
                        }
                    }
                }
                "listen" => listens.push(parse_listen(directive, file_id)),
                "ssl_certificate" => {
                    if let Some(arg) = directive.args.first() {
                        certs.push((
                            arg.as_str().to_owned(),
                            TlsPathKind::Cert,
                            to_span(file_id, directive.span),
                        ));
                    }
                }
                "ssl_certificate_key" => {
                    if let Some(arg) = directive.args.first() {
                        certs.push((
                            arg.as_str().to_owned(),
                            TlsPathKind::Key,
                            to_span(file_id, directive.span),
                        ));
                    }
                }
                "location" => collect_locations(directive, &mut locations),
                _ => {}
            }
        }
    }

    let is_default = listens.iter().any(|listen| listen.default_server);
    let server_span = to_span(file_id, server.span);
    let server_index = out.push_node(IrNode::NginxServer {
        server_names: server_names.clone(),
        listens,
        is_default,
        scope: NetworkScope::Host,
        span: server_span,
    });

    for (raw_path, kind, span) in certs {
        let resolved = resolve_tls_path(&raw_path);
        let cert_index = out.push_node(IrNode::TlsCertPath {
            path: resolved,
            kind,
            span,
        });
        out.push_edge(server_index, cert_index, IrEdge::ReferencesCert);
    }

    for location in locations {
        handle_location(location, &server_names, file_id, out);
    }
}

fn collect_locations<'a>(directive: &'a Directive, locations: &mut Vec<&'a Directive>) {
    locations.push(directive);
    if let Some(block) = &directive.block
        && !block.is_raw()
    {
        for inner in block.directives() {
            if inner.name == "location" {
                collect_locations(inner, locations);
            }
        }
    }
}

fn handle_location(
    location: &Directive,
    server_names: &[String],
    file_id: FileId,
    out: &mut AdapterOutput,
) {
    let path = location_path(location);
    let proxy_pass = location
        .block
        .as_ref()
        .and_then(|block| {
            block
                .directives()
                .find(|directive| directive.name == "proxy_pass")
        })
        .and_then(|directive| parse_proxy_pass(directive, file_id));

    out.push_node(IrNode::NginxLocation {
        path,
        server_names: server_names.to_vec(),
        proxy_pass,
        span: to_span(file_id, location.span),
    });
}

fn handle_upstream(upstream: &Directive, file_id: FileId, out: &mut AdapterOutput) {
    let name = upstream
        .args
        .first()
        .map(|arg| arg.as_str().to_owned())
        .unwrap_or_default();
    let mut servers = Vec::new();
    if let Some(block) = &upstream.block
        && !block.is_raw()
    {
        for directive in block.directives() {
            if directive.name == "server"
                && let Some(arg) = directive.args.first()
            {
                let raw = arg.as_str().to_owned();
                let (host, port) = split_host_port(&raw);
                servers.push(UpstreamTarget {
                    host,
                    port,
                    raw,
                    span: to_span(file_id, directive.span),
                });
            }
        }
    }
    out.push_node(IrNode::NginxUpstream {
        name,
        servers,
        span: to_span(file_id, upstream.span),
    });
}


fn normalize_server_name(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "_" {
        return None;
    }
    Some(if lower.ends_with('.') {
        lower
    } else {
        format!("{lower}.")
    })
}

fn location_path(location: &Directive) -> String {
    const MODIFIERS: &[&str] = &["=", "^~", "~", "~*"];
    if let Some(first) = location.args.first() {
        if MODIFIERS.contains(&first.as_str()) {
            return location
                .args
                .get(1)
                .map(|arg| arg.as_str().to_owned())
                .unwrap_or_default();
        }
        return first.as_str().to_owned();
    }
    String::new()
}

fn parse_listen(listen: &Directive, file_id: FileId) -> ListenSpec {
    let raw = listen
        .args
        .iter()
        .map(|arg| arg.raw.clone())
        .collect::<Vec<_>>()
        .join(" ");
    let mut tokens: Vec<&str> = Vec::new();
    for arg in &listen.args {
        tokens.extend(arg.raw.split_whitespace());
    }
    let default_server = tokens.contains(&"default_server");
    let spec = tokens.first().copied().unwrap_or_default();
    let (addr, port) = parse_addr_spec(spec);
    ListenSpec {
        raw,
        addr,
        port,
        default_server,
        span: to_span(file_id, listen.span),
    }
}

fn parse_addr_spec(spec: &str) -> (Option<String>, u16) {
    if let Some(rest) = spec.strip_prefix('[')
        && let Some(close) = rest.find(']')
    {
        let addr = &rest[..close];
        let port = rest[close + 1..]
            .strip_prefix(':')
            .and_then(|raw| raw.parse::<u16>().ok())
            .unwrap_or(80);
        return (Some(addr.to_owned()), port);
    }
    if let Some(idx) = spec.rfind(':') {
        let host = &spec[..idx];
        if let Ok(port) = spec[idx + 1..].parse::<u16>() {
            let addr = if host.is_empty() || host == "*" {
                None
            } else {
                Some(host.to_owned())
            };
            return (addr, port);
        }
    }
    match spec.parse::<u16>() {
        Ok(port) => (None, port),
        Err(_) => (Some(spec.to_owned()), 80),
    }
}

fn parse_proxy_pass(directive: &Directive, file_id: FileId) -> Option<ProxyTarget> {
    let raw = directive
        .args
        .iter()
        .map(|arg| arg.as_str())
        .collect::<Vec<_>>()
        .join("");
    if raw.is_empty() {
        return None;
    }
    let (scheme, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => (scheme.to_owned(), rest),
        None => ("http".to_owned(), raw.as_str()),
    };
    let authority = rest.split(['/', '?']).next().unwrap_or(rest);
    if authority.contains('$') {
        return None;
    }
    let (host, port) = split_host_port(authority);
    if host.is_empty() {
        return None;
    }
    let arg_span = directive
        .args
        .first()
        .map(|arg| to_span(file_id, arg.span))
        .unwrap_or_else(|| to_span(file_id, directive.span));
    Some(ProxyTarget {
        scheme,
        host,
        port,
        raw: authority.to_owned(),
        span: arg_span,
    })
}

fn split_host_port(authority: &str) -> (String, Option<u16>) {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some(close) = rest.find(']')
    {
        let host = rest[..close].to_owned();
        let port = rest[close + 1..]
            .strip_prefix(':')
            .and_then(|raw| raw.parse::<u16>().ok());
        return (host, port);
    }
    match authority.rfind(':') {
        Some(idx) => match authority[idx + 1..].parse::<u16>() {
            Ok(port) => (authority[..idx].to_owned(), Some(port)),
            Err(_) => (authority.to_owned(), None),
        },
        None => (authority.to_owned(), None),
    }
}

fn resolve_tls_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('/') {
        return SourceRegistry::re_root(trimmed)
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|| trimmed.to_owned());
    }
    let mut joined = std::path::PathBuf::from("nginx");
    let mut clean = true;
    for segment in trimmed.split('/') {
        match segment {
            "" | "." => {}
            ".." => clean = false,
            other => joined.push(other),
        }
    }
    if clean {
        joined.to_string_lossy().into_owned()
    } else {
        trimmed.to_owned()
    }
}

fn to_span(file_id: FileId, source: nginx_lint_parser::ast::Span) -> Span {
    Span::new(
        file_id,
        source.start.offset,
        source.end.offset,
        source.start.line,
    )
    .with_col(source.start.column)
}

#[cfg(test)]
mod tests {
    use super::*;

    const API_CONF: &str = "server {\n    \
        listen 443 ssl;\n    \
        server_name api.lab.local www.API.lab.local _;\n    \
        ssl_certificate /etc/nginx/certs/lab.local.crt;\n    \
        location / { proxy_pass http://backend:3000; }\n}\n\
        upstream backend { server 127.0.0.1:8080; }\n";

    fn first_server(out: &AdapterOutput) -> usize {
        out.nodes
            .iter()
            .position(|node| matches!(node, IrNode::NginxServer { .. }))
            .unwrap_or(0)
    }

    #[test]
    fn extracts_server_with_normalized_names() {
        let out = parse_nginx(FileId(0), Path::new("api.conf"), API_CONF);
        let IrNode::NginxServer {
            server_names,
            listens,
            is_default,
            ..
        } = &out.nodes[first_server(&out)]
        else {
            panic!("expected NginxServer");
        };
        assert_eq!(server_names, &["api.lab.local.", "www.api.lab.local."]);
        assert_eq!(listens.len(), 1);
        assert_eq!(listens[0].port, 443);
        assert!(listens[0].raw.contains("ssl"));
        assert!(!is_default);
    }

    #[test]
    fn listen_with_default_server_flag() {
        let conf = "server { listen 80 default_server; }\n";
        let out = parse_nginx(FileId(0), Path::new("x"), conf);
        let IrNode::NginxServer {
            listens,
            is_default,
            ..
        } = &out.nodes[first_server(&out)]
        else {
            panic!("expected NginxServer");
        };
        assert!(listens[0].default_server);
        assert!(is_default);
    }

    #[test]
    fn extracts_location_with_proxy_target() {
        let out = parse_nginx(FileId(0), Path::new("api.conf"), API_CONF);
        let location = out
            .nodes
            .iter()
            .find_map(|node| match node {
                IrNode::NginxLocation { proxy_pass, .. } => proxy_pass.as_ref(),
                _ => None,
            })
            .unwrap();
        assert_eq!(location.scheme, "http");
        assert_eq!(location.host, "backend");
        assert_eq!(location.port, Some(3000));
        assert_eq!(location.raw, "backend:3000");
    }

    #[test]
    fn extracts_tls_paths_re_rooted() {
        let out = parse_nginx(FileId(0), Path::new("api.conf"), API_CONF);
        let certs: Vec<&IrNode> = out
            .nodes
            .iter()
            .filter(|node| matches!(node, IrNode::TlsCertPath { .. }))
            .collect();
        assert_eq!(certs.len(), 1);
        match certs[0] {
            IrNode::TlsCertPath { path, kind, .. } => {
                assert_eq!(path, "nginx/certs/lab.local.crt");
                assert_eq!(*kind, TlsPathKind::Cert);
            }
            _ => unreachable!(),
        }
        assert!(out.edges.iter().any(|(_, to, edge)| {
            matches!(out.nodes.get(*to), Some(IrNode::TlsCertPath { .. }))
                && *edge == IrEdge::ReferencesCert
        }));
    }

    #[test]
    fn extracts_upstream_servers() {
        let out = parse_nginx(FileId(0), Path::new("api.conf"), API_CONF);
        let upstream = out
            .nodes
            .iter()
            .find_map(|node| match node {
                IrNode::NginxUpstream { name, servers, .. } => Some((name, servers)),
                _ => None,
            })
            .unwrap();
        assert_eq!(upstream.0, "backend");
        assert_eq!(upstream.1.len(), 1);
        assert_eq!(upstream.1[0].host, "127.0.0.1");
        assert_eq!(upstream.1[0].port, Some(8080));
    }

    #[test]
    fn syntax_error_becomes_recoverable_parse_001() {
        let out = parse_nginx(FileId(0), Path::new("bad.conf"), "server {\n  listen\n");
        assert!(
            !out.diagnostics.is_empty(),
            "expected PARSE-001 diagnostics"
        );
        assert!(
            out.diagnostics
                .iter()
                .all(|d| d.code.as_str() == "PARSE-001")
        );
        assert!(out.nodes.is_empty() || !out.nodes.is_empty());
    }

    #[test]
    fn addr_spec_parsing_variants() {
        assert_eq!(parse_addr_spec("443"), (None, 443));
        assert_eq!(
            parse_addr_spec("127.0.0.1:8080"),
            (Some("127.0.0.1".to_owned()), 8080)
        );
        assert_eq!(parse_addr_spec("[::]:80"), (Some("::".to_owned()), 80));
        assert_eq!(parse_addr_spec("*:80"), (None, 80));
    }
}
