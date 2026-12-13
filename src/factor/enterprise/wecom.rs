use super::Profile;
use crate::error::{Error, Result};
use crate::factor::{http::Http, profile::raw};
use crate::types::Identity;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    pub corp_id: String,
    pub agent_id: String,
    #[serde(default, skip_serializing)]
    pub corp_secret: String,
}

pub struct Wecom {
    config: Config,
    api: String,
    http: Http,
    raw: bool,
}

impl Wecom {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            api: "https://qyapi.weixin.qq.com".into(),
            http: Http::default(),
            raw: false,
        }
    }

    pub fn api(mut self, endpoint: impl Into<String>) -> Self {
        self.api = endpoint.into();
        self
    }

    /// 复用调用方的 HTTP 客户端和连接池。
    pub fn client(mut self, client: reqwest::Client) -> Self {
        self.http.client(client);
        self
    }

    /// 仅在读取详细资料时保留用户资料响应。
    #[must_use]
    pub fn with_raw(mut self) -> Self {
        self.raw = true;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.http.timeout(timeout);
        self
    }

    /// 构造企业微信 Web 扫码授权或企业微信内静默授权链接
    pub fn authorize_url(&self, state: &str, redirect_uri: &str) -> Result<String> {
        let mut u = Url::parse("https://open.work.weixin.qq.com/wwopen/sso/qrConnect")
            .map_err(|e| Error::Internal(e.to_string()))?;

        u.query_pairs_mut()
            .append_pair("appid", &self.config.corp_id)
            .append_pair("agentid", &self.config.agent_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", state);

        Ok(u.to_string())
    }

    /// 用授权码获取统一身份。需要其他资料时，改用 profile。
    pub async fn exchange(&self, code: &str) -> Result<Identity> {
        self.profile(code).await.map(Identity::from)
    }

    /// 获取详细资料。通过 profile.identity() 取身份，无需再次换码。
    pub async fn profile(&self, code: &str) -> Result<Profile> {
        let http = &self.http;

        // 1. 获取 access_token
        let mut token_url = Url::parse(&format!(
            "{}/cgi-bin/gettoken",
            self.api.trim_end_matches('/')
        ))
        .map_err(|error| Error::OAuthError(format!("Invalid WeCom API endpoint: {error}")))?;
        token_url
            .query_pairs_mut()
            .append_pair("corpid", &self.config.corp_id)
            .append_pair("corpsecret", &self.config.corp_secret);
        let token_resp = http
            .get(token_url)?
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "WeCom access_token network error"))?;

        let token_json: serde_json::Value = crate::pkg::http::json(
            token_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "WeCom token HTTP error"))?,
            "WeCom token",
        )
        .await?;

        let access_token = token_json["access_token"].as_str().ok_or_else(|| {
            let err = token_json["errmsg"]
                .as_str()
                .unwrap_or("missing access_token");
            Error::OAuthError(format!("WeCom token error: {err}"))
        })?;

        // 2. 根据 code 获取 user_info
        let mut user_url = Url::parse(&format!(
            "{}/cgi-bin/auth/getuserinfo",
            self.api.trim_end_matches('/')
        ))
        .map_err(|error| Error::OAuthError(format!("Invalid WeCom API endpoint: {error}")))?;
        user_url
            .query_pairs_mut()
            .append_pair("access_token", access_token)
            .append_pair("code", code);
        let user_resp = http
            .get(user_url)?
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "WeCom user_info network error"))?;

        let user_json: serde_json::Value = crate::pkg::http::json(
            user_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "WeCom user HTTP error"))?,
            "WeCom user",
        )
        .await?;

        let identity = Self::identity(&user_json)?;
        let avatar = user_json["avatar"].as_str().map(str::to_owned);
        Ok(Profile::new(
            identity,
            avatar,
            self.raw.then(|| raw(user_json)),
        ))
    }

    /// 仅转换调用方已取得的成员资料，不发起请求。
    pub fn identity(value: &serde_json::Value) -> Result<Identity> {
        let subject = value
            .get("UserId")
            .or_else(|| value.get("userid"))
            .and_then(|v| v.as_str())
            .filter(|subject| !subject.trim().is_empty())
            .ok_or_else(|| Error::AuthFailed("WeCom identity is missing subject".into()))?;
        let mut identity = Identity::new("wecom", subject);
        if let Some(email) = value.get("email").and_then(|v| v.as_str()) {
            identity = identity.email(email);
        }
        if let Some(phone) = value.get("mobile").and_then(|v| v.as_str()) {
            identity = identity.phone(phone);
        }
        if let Some(name) = value.get("name").and_then(|v| v.as_str()) {
            identity = identity.name(name);
        }
        Ok(identity)
    }
}
