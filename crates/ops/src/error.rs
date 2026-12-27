//! Operational errors of the ops layer (thiserror).

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum OpsError {
    #[error("invalid --root `{path}`: {reason}")]
    InvalidRoot {
        path: PathBuf,
        reason: String,
    },

    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

impl OpsError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub type OpsResult<T> = Result<T, OpsError>;
