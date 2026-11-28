use crate::types::Identity;
use serde::{Deserialize, Serialize};

/// 调用方提供的账号凭证记录。
///
/// bridge 不保存此记录；`Users` 只负责在认证时读取它，业务范围和持久化由调用方决定。
#[derive(Clone, Serialize, Deserialize)]
pub struct User {
    /// 调用方提供的稳定主体标识，可以是 UUID、ULID 或外部主体值。
    pub subject: String,
    pub username: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    #[serde(default, skip_serializing)]
    pub password_hash: Option<String>,
    #[serde(default)]
    pub password_algorithm: Option<u16>,
    pub is_active: bool,
}

impl User {
    pub fn identity(&self) -> Identity {
        let mut identity = Identity::new("local", &self.subject).name(&self.username);
        if let Some(email) = &self.email {
            identity = identity.email(email);
        }
        if let Some(phone) = &self.phone {
            identity = identity.phone(phone);
        }
        identity
    }
}
