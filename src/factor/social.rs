pub mod feishu;
pub mod github;
pub mod google;
pub mod wechat;

pub use feishu::Feishu;
pub use github::Github;
pub use google::Google;
pub use wechat::Wechat;

use crate::types::Identity;
use serde::{Deserialize, Serialize};

/// 社交平台返回的标准身份资料。
#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub provider: String,
    pub openid: String,
    pub unionid: Option<String>,
    pub username: Option<String>,
    pub nickname: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub avatar: Option<String>,
    pub raw: Option<serde_json::Value>,
}

impl From<Profile> for Identity {
    fn from(profile: Profile) -> Self {
        Self {
            provider: profile.provider,
            subject: profile.openid,
            email: profile.email,
            phone: profile.phone,
            name: profile.nickname.or(profile.username),
        }
    }
}
