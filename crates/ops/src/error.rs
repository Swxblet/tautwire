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

    #[error("plan `{plan_id}` is blocked: {reason}")]
    PlanBlocked { plan_id: String, reason: String },

    #[error("SHA-256 conflict on `{}`: the file changed since the plan was created", rel_path.display())]
    HashConflict { rel_path: PathBuf },

    #[error("post-apply verification failed (`{tool}`); all files were rolled back")]
    PostVerifyFailed { tool: String },

    #[error("backup for plan `{plan_id}` is missing or corrupt")]
    BackupMissing { plan_id: String },

    #[error("plan `{plan_id}` was not found")]
    PlanNotFound { plan_id: String },

    #[error("plan serialization error: {0}")]
    Serialize(String),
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
