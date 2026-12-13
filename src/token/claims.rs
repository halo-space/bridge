use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub kind: String,
    /// 调用方选定的应用主体。Bridge 不追加来源或改写主体。
    pub sub: String,
    /// 本次认证使用的身份源。未携带来源的 Token 读取为 None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub iss: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    pub exp: i64,
    pub iat: i64,
    pub nbf: i64,
    pub jti: String,
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// 自定义扩展声明 (对齐 Authing 3.18 IdToken 扩展字段)
    #[serde(default, flatten)]
    pub custom: serde_json::Map<String, serde_json::Value>,
}

// 初次签发读取应用提交的身份，刷新只读取已验签的声明。
pub(super) struct Subject<'a> {
    pub sub: &'a str,
    pub username: &'a str,
    pub provider: Option<&'a str>,
}

impl<'a> From<&'a crate::types::Identity> for Subject<'a> {
    fn from(identity: &'a crate::types::Identity) -> Self {
        Self {
            sub: &identity.subject,
            username: identity
                .name
                .as_deref()
                .or(identity.email.as_deref())
                .unwrap_or(&identity.subject),
            provider: Some(&identity.provider),
        }
    }
}

impl<'a> From<&'a Claims> for Subject<'a> {
    fn from(claims: &'a Claims) -> Self {
        Self {
            sub: &claims.sub,
            username: &claims.username,
            provider: claims.provider.as_deref(),
        }
    }
}
