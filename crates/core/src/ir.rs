//! Core data contracts (SPEC section 2): FileId/SourceRegistry,
//! byte-precise Spans, the IrNode/IrEdge topology types and typed
//! Diagnostics (rendered prose lives in app::i18n, never in core).

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FileId(pub usize);

/// contenido).
#[derive(Debug, Clone, Default)]
pub struct SourceRegistry {
    files: Vec<SourceFile>,
    by_path: HashMap<PathBuf, FileId>,
}

#[derive(Debug, Clone)]
pub struct SourceFile {
    pub rel_path: PathBuf,
    pub content: String,
}

impl SourceRegistry {
    pub fn register(&mut self, rel_path: PathBuf, content: String) -> FileId {
        if let Some(existing) = self.by_path.get(&rel_path) {
            return *existing;
        }
        let id = FileId(self.files.len());
        self.by_path.insert(rel_path.clone(), id);
        self.files.push(SourceFile { rel_path, content });
        id
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn file_id(&self, rel_path: &Path) -> Option<FileId> {
        self.by_path.get(rel_path).copied()
    }

    pub fn get(&self, id: FileId) -> CoreResult<&SourceFile> {
        self.files.get(id.0).ok_or(CoreError::UnknownFileId(id))
    }

    pub fn path(&self, id: FileId) -> CoreResult<&Path> {
        self.get(id).map(|f| f.rel_path.as_path())
    }

    pub fn content(&self, id: FileId) -> CoreResult<&str> {
        self.get(id).map(|f| f.content.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = (FileId, &SourceFile)> {
        self.files
            .iter()
            .enumerate()
            .map(|(idx, file)| (FileId(idx), file))
    }

    pub fn re_root(absolute: &str) -> Option<PathBuf> {
        let trimmed = absolute.trim();
        if let Some(rest) = trimmed.strip_prefix("/etc/") {
            if rest.is_empty() {
                return None;
            }
            let mut clean = PathBuf::new();
            for segment in rest.split('/') {
                match segment {
                    "" | "." => {}
                    ".." => return None,
                    other => clean.push(other),
                }
            }
            Some(clean)
        } else {
            None
        }
    }

    pub fn resolve_reference(&self, from: FileId, raw: &str) -> Option<(FileId, PathBuf)> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.starts_with('/') {
            let rel = Self::re_root(trimmed)?;
            let id = self.by_path.get(&rel)?;
            Some((*id, rel))
        } else {
            let base = self.get(from).ok()?.rel_path.parent()?.to_path_buf();
            let mut rel = base;
            for segment in trimmed.split('/') {
                match segment {
                    "" | "." => {}
                    ".." => {
                        if !rel.pop() {
                            return None;
                        }
                    }
                    other => rel.push(other),
                }
            }
            let id = self.by_path.get(&rel)?;
            Some((*id, rel.clone()))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub file_id: FileId,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line: usize,
    pub col: Option<usize>,
}

impl Span {
    pub fn new(file_id: FileId, byte_start: usize, byte_end: usize, line: usize) -> Self {
        Self {
            file_id,
            byte_start,
            byte_end,
            line,
            col: None,
        }
    }

    #[must_use]
    pub fn with_col(mut self, col: usize) -> Self {
        self.col = Some(col);
        self
    }

    pub fn for_line(file_id: FileId, content: &str, line: usize) -> Option<Self> {
        let mut current = 1usize;
        for (offset, byte) in content.bytes().enumerate() {
            if current == line {
                let end = content[offset..]
                    .find('\n')
                    .map_or(content.len(), |idx| offset + idx);
                return Some(Self::new(file_id, offset, end, line));
            }
            if byte == b'\n' {
                current += 1;
            }
        }
        None
    }
}

pub fn normalize_zone_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return String::new();
    }
    if lower.ends_with('.') {
        lower
    } else {
        format!("{lower}.")
    }
}

pub fn normalize_server_fqdn(raw: &str) -> String {
    normalize_zone_name(raw)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkScope {
    Host,
    DockerNetwork(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DnsRecordType {
    A,
    #[serde(rename = "AAAA")]
    Aaaa,
    Cname,
    Txt,
    Ns,
    Soa,
    Mx,
    Ptr,
    Srv,
    Caa,
    Other(String),
}

impl DnsRecordType {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_uppercase().as_str() {
            "A" => Some(Self::A),
            "AAAA" => Some(Self::Aaaa),
            "CNAME" => Some(Self::Cname),
            "TXT" => Some(Self::Txt),
            "NS" => Some(Self::Ns),
            "SOA" => Some(Self::Soa),
            "MX" => Some(Self::Mx),
            "PTR" => Some(Self::Ptr),
            "SRV" => Some(Self::Srv),
            "CAA" => Some(Self::Caa),
            _ => None,
        }
    }
}

impl fmt::Display for DnsRecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::A => f.write_str("A"),
            Self::Aaaa => f.write_str("AAAA"),
            Self::Cname => f.write_str("CNAME"),
            Self::Txt => f.write_str("TXT"),
            Self::Ns => f.write_str("NS"),
            Self::Soa => f.write_str("SOA"),
            Self::Mx => f.write_str("MX"),
            Self::Ptr => f.write_str("PTR"),
            Self::Srv => f.write_str("SRV"),
            Self::Caa => f.write_str("CAA"),
            Self::Other(raw) => f.write_str(raw),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListenSpec {
    pub raw: String,
    pub addr: Option<String>,
    pub port: u16,
    pub default_server: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyTarget {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub raw: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamTarget {
    pub host: String,
    pub port: Option<u16>,
    pub raw: String,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsPathKind {
    Cert,
    Key,
}

impl fmt::Display for TlsPathKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cert => f.write_str("certificate"),
            Self::Key => f.write_str("key"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub zone_origin: String,
    pub raw_name: String,
    pub fqdn: String,
    pub rtype: DnsRecordType,
    pub value: String,
    pub ttl: Option<u32>,
    pub missing_trailing_dot_suspect: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublishedPort {
    pub service: String,
    /// interfaces.
    pub host_ip: Option<String>,
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvVar {
    pub name: String,
    pub defined_in: PathBuf,
    pub has_value: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvReference {
    pub name: String,
    pub has_default: bool,
    pub error_modifier: bool,
    pub used_by_service: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum IrNode {
    DnsZone {
        origin: String,
        file_path: PathBuf,
        span: Span,
    },
    DnsRecord(DnsRecord),
    NginxServer {
        server_names: Vec<String>,
        listens: Vec<ListenSpec>,
        is_default: bool,
        scope: NetworkScope,
        span: Span,
    },
    NginxLocation {
        path: String,
        server_names: Vec<String>,
        proxy_pass: Option<ProxyTarget>,
        span: Span,
    },
    NginxUpstream {
        name: String,
        servers: Vec<UpstreamTarget>,
        span: Span,
    },
    TlsCertPath {
        path: String,
        kind: TlsPathKind,
        span: Span,
    },
    ComposeService {
        compose_file: PathBuf,
        name: String,
        image: Option<String>,
        image_span: Option<Span>,
        networks: Vec<String>,
        span: Span,
    },
    PublishedPort(PublishedPort),
    DockerNetwork {
        name: String,
        span: Span,
    },
    EnvVar(EnvVar),
    EnvReference(EnvReference),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrEdge {
    ResolvesTo,
    ProxiesTo,
    UsesUpstream,
    Includes,
    ReferencesCert,
    BelongsToNetwork,
    PublishesPort,
    UsesEnvVar,
    DefinesEnvVar,
}

impl fmt::Display for IrEdge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::ResolvesTo => "resolves_to",
            Self::ProxiesTo => "proxies_to",
            Self::UsesUpstream => "uses_upstream",
            Self::Includes => "includes",
            Self::ReferencesCert => "references_cert",
            Self::BelongsToNetwork => "belongs_to_network",
            Self::PublishesPort => "publishes_port",
            Self::UsesEnvVar => "uses_env_var",
            Self::DefinesEnvVar => "defines_env_var",
        };
        f.write_str(name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Error => f.write_str("error"),
            Self::Warning => f.write_str("warning"),
            Self::Info => f.write_str("info"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosticCode {
    #[serde(rename = "PARSE-001")]
    Parse001,
    #[serde(rename = "CFG-001")]
    Cfg001,
    #[serde(rename = "DNS-001")]
    Dns001,
    #[serde(rename = "NET-001")]
    Net001,
    #[serde(rename = "NET-002")]
    Net002,
    #[serde(rename = "TLS-001")]
    Tls001,
    #[serde(rename = "ENV-001")]
    Env001,
}

impl DiagnosticCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Parse001 => "PARSE-001",
            Self::Cfg001 => "CFG-001",
            Self::Dns001 => "DNS-001",
            Self::Net001 => "NET-001",
            Self::Net002 => "NET-002",
            Self::Tls001 => "TLS-001",
            Self::Env001 => "ENV-001",
        }
    }
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserKind {
    Nginx,
    BindConf,
    BindZone,
    Compose,
    Env,
}

impl ParserKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Nginx => "nginx",
            Self::BindConf => "named.conf",
            Self::BindZone => "zone file",
            Self::Compose => "compose",
            Self::Env => ".env",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefKind {
    NginxInclude,
    BindInclude,
    BindZoneFile,
    ComposeEnvFile,
}

impl RefKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NginxInclude => "include",
            Self::BindInclude => "include",
            Self::BindZoneFile => "zone file",
            Self::ComposeEnvFile => "env_file",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefFailure {
    Missing,
    EscapesRoot,
    Cycle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspectRecord {
    pub raw_name: String,
    pub resolved_fqdn: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyFailure {
    UnknownUpstream,
    NoListenerOnPort {
        port: u16,
    },
    ServiceWithoutPublishedPort {
        service: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelatedRole {
    SuspectRecord,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum DiagnosticKind {
    Syntax {
        parser: ParserKind,
        message: String,
    },
    MissingRef {
        kind: RefKind,
        pattern: String,
        reason: RefFailure,
    },
    ServerNameWithoutRecord {
        server_name: String,
        suspect: Option<SuspectRecord>,
    },
    UnreachableProxyTarget {
        target: String,
        reason: ProxyFailure,
    },
    PortExposedOnAllInterfaces {
        service: String,
        host_port: u16,
    },
    MissingTlsAsset {
        path: String,
        kind: TlsPathKind,
    },
    UndefinedEnvReference {
        var: String,
        service: String,
        error_modifier: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelatedSpan {
    pub span: Span,
    pub role: RelatedRole,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub severity: Severity,
    pub kind: DiagnosticKind,
    pub primary_span: Span,
    pub related_spans: Vec<RelatedSpan>,
}

impl Diagnostic {
    pub fn new(
        code: DiagnosticCode,
        severity: Severity,
        kind: DiagnosticKind,
        primary_span: Span,
    ) -> Self {
        Self {
            code,
            severity,
            kind,
            primary_span,
            related_spans: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_related(mut self, span: Span, role: RelatedRole) -> Self {
        self.related_spans.push(RelatedSpan { span, role });
        self
    }

    pub fn sort_key(&self) -> (usize, usize, &'static str) {
        (
            self.primary_span.file_id.0,
            self.primary_span.line,
            self.code.as_str(),
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
}

impl SeverityCounts {
    pub fn add(&mut self, severity: Severity) {
        match severity {
            Severity::Error => self.errors += 1,
            Severity::Warning => self.warnings += 1,
            Severity::Info => self.infos += 1,
        }
    }

    pub fn count_of(diagnostics: &[Diagnostic]) -> Self {
        let mut counts = Self::default();
        for diagnostic in diagnostics {
            counts.add(diagnostic.severity);
        }
        counts
    }

    pub fn has_errors(&self) -> bool {
        self.errors > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn re_root_maps_etc_under_root() {
        assert_eq!(
            SourceRegistry::re_root("/etc/nginx/sites-enabled/api.conf"),
            Some(PathBuf::from("nginx/sites-enabled/api.conf"))
        );
        assert_eq!(
            SourceRegistry::re_root("/etc/bind/zones/db.lab.local"),
            Some(PathBuf::from("bind/zones/db.lab.local"))
        );
    }

    #[test]
    fn re_root_rejects_escapes_and_non_etc() {
        assert_eq!(SourceRegistry::re_root("/var/cache/bind"), None);
        assert_eq!(SourceRegistry::re_root("/etc/../../etc/passwd"), None);
        assert_eq!(SourceRegistry::re_root("/etc/"), None);
        assert_eq!(SourceRegistry::re_root("relative.conf"), None);
    }

    #[test]
    fn resolve_reference_absolute_and_relative() {
        let mut registry = SourceRegistry::default();
        let conf = registry.register(PathBuf::from("nginx/nginx.conf"), "x".to_owned());
        registry.register(
            PathBuf::from("nginx/sites-enabled/api.conf"),
            "y".to_owned(),
        );
        registry.register(PathBuf::from("bind/zones/db.lab.local"), "z".to_owned());

        let (id, rel) = registry
            .resolve_reference(conf, "/etc/nginx/sites-enabled/api.conf")
            .unwrap();
        assert_eq!(rel, PathBuf::from("nginx/sites-enabled/api.conf"));
        assert_eq!(registry.path(id).unwrap(), rel.as_path());

        let (_, rel) = registry
            .resolve_reference(conf, "/etc/bind/zones/db.lab.local")
            .unwrap();
        assert_eq!(rel, PathBuf::from("bind/zones/db.lab.local"));

        let (_, rel) = registry
            .resolve_reference(conf, "sites-enabled/api.conf")
            .unwrap();
        assert_eq!(rel, PathBuf::from("nginx/sites-enabled/api.conf"));

        assert!(registry.resolve_reference(conf, "../x.conf").is_none());
        assert!(registry.resolve_reference(conf, "/var/x").is_none());
    }

    #[test]
    fn span_for_line_returns_exact_byte_range() {
        let content = "l1\nl2 longer\nl3\n";
        let span = Span::for_line(FileId(0), content, 2).unwrap();
        assert_eq!(span.line, 2);
        assert_eq!(&content[span.byte_start..span.byte_end], "l2 longer");
        assert!(Span::for_line(FileId(0), content, 99).is_none());
    }

    #[test]
    fn registry_register_is_idempotent_by_path() {
        let mut registry = SourceRegistry::default();
        let first = registry.register(PathBuf::from("a.conf"), "one".to_owned());
        let second = registry.register(PathBuf::from("a.conf"), "two".to_owned());
        assert_eq!(first, second);
        assert_eq!(registry.content(first).unwrap(), "one");
    }
}
