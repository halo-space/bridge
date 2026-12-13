use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Password,
    Sms,
    Email,
    Totp,
    Passkey,
    Social,
    Enterprise,
    Magic,
}

/// 一次认证成功的结果。验证顺序由调用方的 Pipeline 决定。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResult {
    pub identity: super::Identity,
    pub method: Method,
    pub at: i64,
}

impl AuthResult {
    pub fn new(identity: super::Identity, method: Method) -> Self {
        Self {
            identity,
            method,
            at: crate::pkg::time::now(),
        }
    }
}
