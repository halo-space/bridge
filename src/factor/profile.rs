use crate::types::Identity;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 企业身份源的用户资料或外部 OIDC 已验签的资料。
#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub provider: String,
    pub subject: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub name: Option<String>,
    pub avatar: Option<String>,
    /// 仅在开启 with_raw 后返回。不会包含换码接口的令牌响应。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<Value>,
}

impl Profile {
    pub(super) fn new(identity: Identity, avatar: Option<String>, raw: Option<Value>) -> Self {
        Self {
            provider: identity.provider,
            subject: identity.subject,
            email: identity.email,
            phone: identity.phone,
            name: identity.name,
            avatar,
            raw,
        }
    }

    /// 保留这份资料，另取统一身份。不会复制 raw。
    pub fn identity(&self) -> Identity {
        Identity {
            provider: self.provider.clone(),
            subject: self.subject.clone(),
            email: self.email.clone(),
            phone: self.phone.clone(),
            name: self.name.clone(),
        }
    }
}

impl From<Profile> for Identity {
    fn from(profile: Profile) -> Self {
        Self {
            provider: profile.provider,
            subject: profile.subject,
            email: profile.email,
            phone: profile.phone,
            name: profile.name,
        }
    }
}

// 只接收用户资料或已验签的声明。额外剔除上游混入的凭证，包括嵌套对象和数组。
pub(super) fn raw(mut value: Value) -> Value {
    fn clean(value: &mut Value) {
        match value {
            Value::Object(fields) => fields.retain(|key, item| {
                let key = key.replace(['_', '-'], "").to_ascii_lowercase();
                if key.ends_with("token")
                    || key.ends_with("secret")
                    || matches!(
                        key.as_str(),
                        "authorization"
                            | "password"
                            | "userticket"
                            | "code"
                            | "codeverifier"
                            | "nonce"
                    )
                {
                    return false;
                }
                clean(item);
                true
            }),
            Value::Array(items) => items.iter_mut().for_each(clean),
            _ => {}
        }
    }
    clean(&mut value);
    value
}
