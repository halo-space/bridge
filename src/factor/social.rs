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
    /// 通过 with_raw 选择保留用户资料，默认省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<serde_json::Value>,
}

impl Profile {
    /// 从同一份资料取得身份，不复制原始响应，也不再次使用授权码。
    pub fn identity(&self) -> Identity {
        Identity {
            provider: self.provider.clone(),
            subject: self.openid.clone(),
            email: self.email.clone(),
            phone: self.phone.clone(),
            name: self.nickname.as_ref().or(self.username.as_ref()).cloned(),
        }
    }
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
