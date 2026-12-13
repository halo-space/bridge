use super::Profile;
use crate::error::{Error, Result};
use crate::factor::{http::Http, profile::raw};
use crate::types::Identity;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    pub client_id: String,
    #[serde(default, skip_serializing)]
    pub client_secret: String,
}

pub struct Dingtalk {
    config: Config,
    api: String,
    http: Http,
    raw: bool,
}

impl Dingtalk {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            api: "https://api.dingtalk.com".into(),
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

    /// 构造钉钉 OAuth2.0 统一登录授权链接
    pub fn authorize_url(&self, state: &str, redirect_uri: &str) -> Result<String> {
        let mut u = Url::parse("https://login.dingtalk.com/oauth2/auth")
            .map_err(|e| Error::Internal(e.to_string()))?;

        u.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", "openid corpid")
            .append_pair("state", state)
            .append_pair("prompt", "consent");

        Ok(u.to_string())
    }

    /// 用授权码获取统一身份。需要其他资料时，改用 profile。
    pub async fn exchange(&self, code: &str) -> Result<Identity> {
        self.profile(code).await.map(Identity::from)
    }

    /// 获取详细资料。通过 profile.identity() 取身份，无需再次换码。
    pub async fn profile(&self, code: &str) -> Result<Profile> {
        let http = &self.http;
        let token_url = format!(
            "{}/v1.0/oauth2/userAccessToken",
            self.api.trim_end_matches('/')
        );

        let body = serde_json::json!({
            "clientId": self.config.client_id,
            "clientSecret": self.config.client_secret,
            "code": code,
            "grantType": "authorization_code"
        });

        let resp = http
            .post(token_url)?
            .json(&body)
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "Dingtalk token exchange network error"))?;

        let token_json: serde_json::Value = crate::pkg::http::json(
            resp.error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "Dingtalk token HTTP error"))?,
            "Dingtalk token",
        )
        .await?;

        let access_token = token_json["accessToken"].as_str().ok_or_else(|| {
            let msg = token_json["message"]
                .as_str()
                .unwrap_or("missing accessToken");
            Error::OAuthError(format!("Dingtalk token error: {msg}"))
        })?;

        // 拉取用户信息
        let user_url = format!("{}/v1.0/contact/users/me", self.api.trim_end_matches('/'));
        let user_resp = http
            .get(user_url)?
            .header("x-acs-dingtalk-access-token", access_token)
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "Dingtalk user fetch network error"))?;

        let user_json: serde_json::Value = crate::pkg::http::json(
            user_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "Dingtalk user HTTP error"))?,
            "Dingtalk user",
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
            .get("unionId")
            .or_else(|| value.get("openId"))
            .and_then(|v| v.as_str())
            .filter(|subject| !subject.trim().is_empty())
            .ok_or_else(|| Error::AuthFailed("Dingtalk identity is missing subject".into()))?;
        let mut identity = Identity::new("dingtalk", subject);
        if let Some(email) = value.get("email").and_then(|v| v.as_str()) {
            identity = identity.email(email);
        }
        if let Some(phone) = value.get("mobile").and_then(|v| v.as_str()) {
            identity = identity.phone(phone);
        }
        if let Some(name) = value.get("nick").and_then(|v| v.as_str()) {
            identity = identity.name(name);
        }
        Ok(identity)
    }
}
