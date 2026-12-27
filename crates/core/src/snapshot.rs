//! In-memory snapshot of everything under --root: classification,
//! content and SHA-256 per file, plus existing paths for the
//! existence rules (TLS-001, CFG-001).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum FileKind {
    NginxConfig,
    BindConfig,
    BindZone {
        origin: String,
    },
    ComposeYaml,
    DotEnv,
    TlsAsset,
    Other,
}

impl FileKind {
    pub fn is_parseable(&self) -> bool {
        matches!(
            self,
            Self::NginxConfig
                | Self::BindConfig
                | Self::BindZone { .. }
                | Self::ComposeYaml
                | Self::DotEnv
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileEntry {
    pub rel_path: PathBuf,
    pub kind: FileKind,
    pub content: Option<String>,
    pub sha256: String,
    pub exists: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub root_display: PathBuf,
    pub files: BTreeMap<PathBuf, FileEntry>,
    pub existing_paths: BTreeSet<PathBuf>,
}

impl Snapshot {
    pub fn entry(&self, rel_path: &Path) -> Option<&FileEntry> {
        self.files.get(rel_path)
    }

    pub fn exists(&self, rel_path: &Path) -> bool {
        self.existing_paths.contains(rel_path)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&PathBuf, &FileEntry)> {
        self.files.iter()
    }

    pub fn upsert(&mut self, entry: FileEntry) {
        if entry.exists {
            self.existing_paths.insert(entry.rel_path.clone());
        }
        self.files.insert(entry.rel_path.clone(), entry);
    }
}

pub fn classify(rel_path: &Path, content: Option<&str>) -> FileKind {
    let name = rel_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let lower = name.to_ascii_lowercase();

    if lower.starts_with("named") {
        return FileKind::BindConfig;
    }
    if lower.starts_with("db.") || lower.ends_with(".zone") || lower.ends_with(".db") {
        let origin = content.and_then(scan_origin_hint).unwrap_or_default();
        return FileKind::BindZone { origin };
    }
    if lower == ".env" || lower.starts_with(".env.") {
        return FileKind::DotEnv;
    }
    if matches!(
        lower.as_str(),
        "compose.yaml" | "compose.yml" | "docker-compose.yaml" | "docker-compose.yml"
    ) {
        return FileKind::ComposeYaml;
    }
    if lower.ends_with(".conf") {
        return FileKind::NginxConfig;
    }
    if lower.ends_with(".crt") || lower.ends_with(".key") || lower.ends_with(".pem") {
        return FileKind::TlsAsset;
    }
    FileKind::Other
}

fn scan_origin_hint(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("$ORIGIN") {
            let origin = rest.trim();
            if !origin.is_empty() {
                return Some(origin.to_ascii_lowercase());
            }
        }
    }
    None
}
