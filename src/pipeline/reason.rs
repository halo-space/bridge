use serde::{Deserialize, Serialize};

/// Pipeline 返回给调用方的稳定原因。流程能否继续由 Progress 决定。
/// retry_after 的单位为秒，None 表示调用方的策略未提供等待时长。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "code", content = "details", rename_all = "snake_case")]
pub enum Reason {
    #[error("Invalid credentials")]
    InvalidCredentials,
    #[error("Invalid verification code")]
    InvalidCode,
    #[error("Verification code expired")]
    ExpiredCode,
    #[error("Rate limit exceeded")]
    Limited { retry_after: Option<u64> },
    #[error("Authentication locked")]
    Locked { retry_after: Option<u64> },
    #[error("Access blocked")]
    Blocked,
    #[error("Missing authenticated identity")]
    MissingIdentity,
    #[error("Identity mismatch")]
    IdentityMismatch,
    #[error("Missing field: {0}")]
    MissingField(String),
    #[error("Conflicting branch inputs")]
    ConflictingInputs,
    #[error("All branches failed")]
    AllFailed,
    #[error("Pipeline has no executable branch")]
    NoBranch,
    #[error("Pipeline step limit exceeded")]
    StepLimit,
    #[error("Pipeline node limit exceeded")]
    NodeLimit,
    #[error("Pipeline node timeout")]
    Timeout,
    #[error("Pipeline execution interrupted")]
    Interrupted,
    #[error("Pipeline effect is already running")]
    Busy,
    #[error("Service temporarily unavailable")]
    Unavailable,
    /// 自定义 Runner 提供的稳定标识，不应包含凭证或底层错误文本。
    #[error("{0}")]
    Custom(String),
}
