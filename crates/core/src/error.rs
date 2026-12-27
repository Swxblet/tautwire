//! Typed errors for tautwire-core (thiserror).
//! Recoverable parse failures are not errors here: adapters emit them
//! as PARSE-001 diagnostics so the pipeline keeps going.

use std::path::PathBuf;

use crate::ir::FileId;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("unknown file id {0:?}")]
    UnknownFileId(FileId),

    #[error("unknown source file: {0}")]
    UnknownSource(PathBuf),

    #[error("path escapes the analysis root: {0}")]
    PathEscapesRoot(PathBuf),

    #[error("serialization error: {0}")]
    Serialize(String),
}

pub type CoreResult<T> = Result<T, CoreError>;
