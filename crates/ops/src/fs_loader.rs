//! Safe loader under --root: recursive scan with strict containment,
//! SHA-256 hashing, cross-file reference expansion (include, file,
//! env_file with globs) and include-cycle detection.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tautwire_core::ir::{
    Diagnostic, DiagnosticCode, DiagnosticKind, FileId, RefFailure, RefKind, Severity,
    SourceRegistry, Span,
};
use tautwire_core::snapshot::{FileEntry, FileKind, Snapshot, classify};

use crate::error::{OpsError, OpsResult};

#[derive(Debug, Clone)]
pub struct LoadedTree {
    pub root_display: PathBuf,
    pub snapshot: Snapshot,
    pub registry: SourceRegistry,
    pub includes: Vec<(FileId, FileId)>,
    pub issues: Vec<LoaderIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoaderIssue {
    MissingRef {
        file: PathBuf,
        line: usize,
        kind: RefKind,
        pattern: String,
    },
    EscapedRef {
        file: PathBuf,
        line: usize,
        kind: RefKind,
        pattern: String,
    },
    IncludeCycle {
        file: PathBuf,
        line: usize,
        kind: RefKind,
        pattern: String,
    },
}

impl LoaderIssue {
    pub fn to_diagnostic(&self, registry: &SourceRegistry) -> Option<Diagnostic> {
        let (file, line, kind, pattern, reason) = match self {
            Self::MissingRef {
                file,
                line,
                kind,
                pattern,
            } => (file, *line, *kind, pattern.clone(), RefFailure::Missing),
            Self::EscapedRef {
                file,
                line,
                kind,
                pattern,
            } => (file, *line, *kind, pattern.clone(), RefFailure::EscapesRoot),
            Self::IncludeCycle {
                file,
                line,
                kind,
                pattern,
            } => (file, *line, *kind, pattern.clone(), RefFailure::Cycle),
        };
        let file_id = registry.file_id(file)?;
        let content = registry.content(file_id).ok()?;
        let span = Span::for_line(file_id, content, line)
            .unwrap_or_else(|| Span::new(file_id, 0, 1, line.max(1)));
        Some(Diagnostic::new(
            DiagnosticCode::Cfg001,
            Severity::Error,
            DiagnosticKind::MissingRef {
                kind,
                pattern,
                reason,
            },
            span,
        ))
    }
}

/// # Errors
pub fn load_root(root: &Path) -> OpsResult<LoadedTree> {
    let canonical = match fs::canonicalize(root) {
        Ok(path) => path,
        Err(_) => {
            return Err(OpsError::InvalidRoot {
                path: root.to_path_buf(),
                reason: "path not found or not accessible".to_owned(),
            });
        }
    };
    if !canonical.is_dir() {
        return Err(OpsError::InvalidRoot {
            path: root.to_path_buf(),
            reason: "not a directory".to_owned(),
        });
    }

    let mut snapshot = Snapshot {
        root_display: root.to_path_buf(),
        ..Snapshot::default()
    };

    scan_dir(&canonical, &canonical, &mut snapshot)?;

    let mut registry = SourceRegistry::default();
    let parseable: Vec<(PathBuf, String)> = snapshot
        .files
        .iter()
        .filter(|(_, entry)| entry.kind.is_parseable())
        .filter_map(|(rel, entry)| {
            entry
                .content
                .as_ref()
                .map(|content| (rel.clone(), content.clone()))
        })
        .collect();
    for (rel, content) in parseable {
        registry.register(rel, content);
    }

    let raw_refs = collect_raw_refs(&snapshot, &registry);
    let mut includes: Vec<(FileId, FileId)> = Vec::new();
    let mut include_details: Vec<IncludeEdge> = Vec::new();
    let mut issues: Vec<LoaderIssue> = Vec::new();
    for (from, raw) in raw_refs {
        resolve_reference(
            &canonical,
            &mut snapshot,
            &mut registry,
            from,
            &raw,
            &mut includes,
            &mut include_details,
            &mut issues,
        );
    }
    detect_cycles(&include_details, &registry, &mut issues);

    Ok(LoadedTree {
        root_display: root.to_path_buf(),
        snapshot,
        registry,
        includes,
        issues,
    })
}


fn scan_dir(abs_root: &Path, dir: &Path, snapshot: &mut Snapshot) -> OpsResult<()> {
    let entries = fs::read_dir(dir).map_err(|error| OpsError::io(dir, error))?;
    for entry in entries {
        let entry = entry.map_err(|error| OpsError::io(dir, error))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|error| OpsError::io(&path, error))?;

        if file_type.is_dir() {
            scan_dir(abs_root, &path, snapshot)?;
            continue;
        }
        if file_type.is_symlink() {
            match fs::canonicalize(&path) {
                Ok(target) if target.starts_with(abs_root) => {
                    if target.is_dir() {
                        scan_dir(abs_root, &target, snapshot)?;
                        continue;
                    }
                }
                _ => continue,
            }
        } else if !file_type.is_file() {
            continue;
        }

        let rel = match path.strip_prefix(abs_root) {
            Ok(rel) => rel.to_path_buf(),
            Err(_) => continue,
        };
        let bytes = fs::read(&path).map_err(|error| OpsError::io(&path, error))?;

        let kind_by_name = classify(&rel, None);
        let content = if kind_by_name.is_parseable() {
            String::from_utf8(bytes.clone()).ok()
        } else {
            None
        };
        let kind = match (&kind_by_name, &content) {
            (FileKind::BindZone { .. }, Some(text)) => classify(&rel, Some(text)),
            _ => kind_by_name,
        };

        snapshot.upsert(FileEntry {
            rel_path: rel,
            kind,
            content,
            sha256: to_hex(&Sha256::digest(&bytes)),
            exists: true,
        });
    }
    Ok(())
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}


#[derive(Debug, Clone)]
struct RawRef {
    line: usize,
    kind: RefKind,
    pattern: String,
}

#[derive(Debug, Clone)]
struct IncludeEdge {
    from: FileId,
    to: FileId,
    line: usize,
    kind: RefKind,
    pattern: String,
}

fn collect_raw_refs(snapshot: &Snapshot, registry: &SourceRegistry) -> Vec<(FileId, RawRef)> {
    let mut out = Vec::new();
    for (file_id, source) in registry.iter() {
        let Some(entry) = snapshot.entry(&source.rel_path) else {
            continue;
        };
        let refs = match &entry.kind {
            FileKind::NginxConfig => scan_nginx_refs(&source.content),
            FileKind::BindConfig => scan_bind_refs(&source.content),
            FileKind::BindZone { .. } => scan_zone_refs(&source.content),
            FileKind::ComposeYaml => scan_compose_refs(&source.content),
            FileKind::DotEnv => Vec::new(),
            _ => Vec::new(),
        };
        for raw in refs {
            out.push((file_id, raw));
        }
    }
    out
}

fn scan_nginx_refs(content: &str) -> Vec<RawRef> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for (position, token) in tokens.iter().enumerate() {
            if *token == "include"
                && let Some(target) = tokens.get(position + 1)
                && let Some(pattern) = take_until_semicolon(target)
            {
                out.push(RawRef {
                    line: idx + 1,
                    kind: RefKind::NginxInclude,
                    pattern,
                });
            }
        }
    }
    out
}

fn scan_bind_refs(content: &str) -> Vec<RawRef> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for (position, token) in tokens.iter().enumerate() {
            let kind = match *token {
                "include" => RefKind::BindInclude,
                "file" => RefKind::BindZoneFile,
                _ => continue,
            };
            if let Some(target) = tokens.get(position + 1)
                && let Some(pattern) = take_until_semicolon(target)
            {
                out.push(RawRef {
                    line: idx + 1,
                    kind,
                    pattern,
                });
            }
        }
    }
    out
}

fn scan_zone_refs(content: &str) -> Vec<RawRef> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("$INCLUDE ") {
            let pattern = rest
                .split_whitespace()
                .next()
                .map(str::to_owned)
                .unwrap_or_default();
            if !pattern.is_empty() {
                out.push(RawRef {
                    line: idx + 1,
                    kind: RefKind::BindInclude,
                    pattern: unquote(&pattern),
                });
            }
        }
    }
    out
}

fn scan_compose_refs(content: &str) -> Vec<RawRef> {
    let mut out = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim_start();
        let Some(rest) = trimmed.strip_prefix("env_file:") else {
            idx += 1;
            continue;
        };
        let line_no = idx + 1;
        let inline = rest.trim();
        if !inline.is_empty() {
            out.push(RawRef {
                line: line_no,
                kind: RefKind::ComposeEnvFile,
                pattern: unquote(inline),
            });
        } else {
            let base_indent = line.len() - line.trim_start().len();
            let mut cursor = idx + 1;
            while cursor < lines.len() {
                let candidate = lines[cursor];
                let candidate_trimmed = candidate.trim_start();
                let indent = candidate.len() - candidate_trimmed.len();
                if candidate_trimmed.is_empty() {
                    cursor += 1;
                    continue;
                }
                if indent <= base_indent {
                    break;
                }
                if let Some(item) = candidate_trimmed.strip_prefix("- ") {
                    out.push(RawRef {
                        line: cursor + 1,
                        kind: RefKind::ComposeEnvFile,
                        pattern: unquote(item.trim()),
                    });
                } else {
                    break;
                }
                cursor += 1;
            }
            idx = cursor;
            continue;
        }
        idx += 1;
    }
    out
}

fn take_until_semicolon(token: &str) -> Option<String> {
    let end = token.find(';')?;
    Some(unquote(&token[..end]))
}

fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let first = bytes[0];
        let last = bytes[trimmed.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return trimmed[1..trimmed.len() - 1].to_owned();
        }
    }
    trimmed.to_owned()
}


#[allow(clippy::too_many_arguments)]
fn resolve_reference(
    abs_root: &Path,
    snapshot: &mut Snapshot,
    registry: &mut SourceRegistry,
    from: FileId,
    raw: &RawRef,
    includes: &mut Vec<(FileId, FileId)>,
    include_details: &mut Vec<IncludeEdge>,
    issues: &mut Vec<LoaderIssue>,
) {
    let from_rel = match registry.path(from) {
        Ok(path) => path.to_path_buf(),
        Err(_) => return,
    };
    let issue = |issues: &mut Vec<LoaderIssue>, reason: RefFailure| {
        issues.push(match reason {
            RefFailure::Missing => LoaderIssue::MissingRef {
                file: from_rel.clone(),
                line: raw.line,
                kind: raw.kind,
                pattern: raw.pattern.clone(),
            },
            RefFailure::EscapesRoot => LoaderIssue::EscapedRef {
                file: from_rel.clone(),
                line: raw.line,
                kind: raw.kind,
                pattern: raw.pattern.clone(),
            },
            RefFailure::Cycle => LoaderIssue::IncludeCycle {
                file: from_rel.clone(),
                line: raw.line,
                kind: raw.kind,
                pattern: raw.pattern.clone(),
            },
        });
    };

    let base: Option<PathBuf> = if raw.pattern.starts_with('/') {
        SourceRegistry::re_root(&raw.pattern)
    } else {
        match raw.kind {
            RefKind::NginxInclude => {
                Some(join_clean(PathBuf::from("nginx"), &raw.pattern))
            }
            RefKind::BindInclude | RefKind::BindZoneFile | RefKind::ComposeEnvFile => {
                from_rel
                    .parent()
                    .map(|parent| join_clean(parent.to_path_buf(), &raw.pattern))
            }
        }
    };
    let Some(candidate) = base else {
        issue(issues, RefFailure::EscapesRoot);
        return;
    };

    if has_glob(&raw.pattern) {
        let matches = expand_glob(snapshot, &candidate);
        if matches.is_empty() {
            issue(issues, RefFailure::Missing);
            return;
        }
        for rel in matches {
            promote_and_link(
                abs_root,
                snapshot,
                registry,
                from,
                &rel,
                raw,
                includes,
                include_details,
            );
        }
        return;
    }

    if !snapshot.exists(&candidate) {
        issue(issues, RefFailure::Missing);
        return;
    }
    promote_and_link(
        abs_root,
        snapshot,
        registry,
        from,
        &candidate,
        raw,
        includes,
        include_details,
    );
}

fn join_clean(mut base: PathBuf, relative: &str) -> PathBuf {
    for segment in relative.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                let _ = base.pop();
            }
            other => base.push(other),
        }
    }
    base
}

fn has_glob(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?') || pattern.contains('[')
}

fn expand_glob(snapshot: &Snapshot, candidate: &Path) -> Vec<PathBuf> {
    let pattern = candidate.to_string_lossy().into_owned();
    let glob_start = pattern.find(['*', '?', '[']).unwrap_or(pattern.len());
    let slash_before = pattern[..glob_start]
        .rfind('/')
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let (dir_prefix, name_glob) = pattern.split_at(slash_before);
    let dir_globbed = dir_prefix.contains(['*', '?', '[']);

    let dir_ok = |rel: &Path| -> bool {
        if dir_globbed {
            rel.to_string_lossy().starts_with(&pattern[..glob_start])
        } else {
            rel.parent()
                .map(|parent| parent.to_string_lossy() == dir_prefix.trim_end_matches('/'))
                .unwrap_or(false)
        }
    };

    let Ok(glob) = globset::Glob::new(name_glob) else {
        return Vec::new();
    };
    let matcher = glob.compile_matcher();
    let mut matches: Vec<PathBuf> = snapshot
        .existing_paths
        .iter()
        .filter(|rel| dir_ok(rel))
        .filter(|rel| {
            rel.file_name()
                .map(|name| matcher.is_match(name))
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    matches.sort();
    matches
}

#[allow(clippy::too_many_arguments)]
fn promote_and_link(
    abs_root: &Path,
    snapshot: &mut Snapshot,
    registry: &mut SourceRegistry,
    from: FileId,
    rel: &Path,
    raw: &RawRef,
    includes: &mut Vec<(FileId, FileId)>,
    include_details: &mut Vec<IncludeEdge>,
) {
    if registry.file_id(rel).is_none() {
        let Some(entry) = snapshot.entry(rel) else {
            return;
        };
        let promoted_kind = match raw.kind {
            RefKind::NginxInclude => FileKind::NginxConfig,
            RefKind::BindInclude => FileKind::BindConfig,
            RefKind::BindZoneFile => FileKind::BindZone {
                origin: String::new(),
            },
            RefKind::ComposeEnvFile => FileKind::DotEnv,
        };
        let content = match &entry.content {
            Some(content) => Some(content.clone()),
            None => fs::read(abs_root.join(rel))
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok()),
        };
        let mut promoted = entry.clone();
        promoted.kind = promoted_kind;
        promoted.content = content.clone();
        snapshot.upsert(promoted);
        if let Some(text) = content {
            registry.register(rel.to_path_buf(), text);
        }
    }

    if let Some(to) = registry.file_id(rel) {
        includes.push((from, to));
        include_details.push(IncludeEdge {
            from,
            to,
            line: raw.line,
            kind: raw.kind,
            pattern: raw.pattern.clone(),
        });
    }
}


fn detect_cycles(
    include_details: &[IncludeEdge],
    registry: &SourceRegistry,
    issues: &mut Vec<LoaderIssue>,
) {
    let mut adjacency: BTreeMap<FileId, Vec<&IncludeEdge>> = BTreeMap::new();
    for edge in include_details {
        adjacency.entry(edge.from).or_default().push(edge);
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Color {
        White,
        Grey,
        Black,
    }
    let mut colors: HashMap<FileId, Color> =
        adjacency.keys().map(|id| (*id, Color::White)).collect();
    let mut stack: Vec<FileId> = Vec::new();

    for start in adjacency.keys().copied().collect::<Vec<_>>() {
        if colors.get(&start).copied() != Some(Color::White) {
            continue;
        }
        stack.push(start);
        while let Some(&current) = stack.last() {
            colors.insert(current, Color::Grey);
            let neighbors: Vec<FileId> = adjacency
                .get(&current)
                .map(|edges| edges.iter().map(|edge| edge.to).collect())
                .unwrap_or_default();
            let mut advanced = false;
            for to in neighbors {
                match colors.get(&to).copied() {
                    Some(Color::Grey) => {
                        if let Some(edge) = adjacency
                            .get(&current)
                            .and_then(|edges| edges.iter().find(|edge| edge.to == to))
                        {
                            let file = registry
                                .path(edge.from)
                                .map(|path| path.to_path_buf())
                                .unwrap_or_default();
                            let pattern = registry
                                .path(edge.to)
                                .map(|path| path.to_string_lossy().into_owned())
                                .unwrap_or_else(|_| edge.pattern.clone());
                            issues.push(LoaderIssue::IncludeCycle {
                                file,
                                line: edge.line,
                                kind: edge.kind,
                                pattern,
                            });
                        }
                    }
                    Some(Color::White) => {
                        stack.push(to);
                        advanced = true;
                        break;
                    }
                    _ => {}
                }
            }
            if !advanced {
                stack.pop();
                colors.insert(current, Color::Black);
            }
        }
    }
}
