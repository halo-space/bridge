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
    pub scope: Option<String>,
}

pub struct Google {
    config: Config,
    auth: String,
    authorize: String,
    userinfo: String,
    http: Http,
    raw: bool,
}

impl Google {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            auth: "https://oauth2.googleapis.com".into(),
            authorize: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            userinfo: "https://openidconnect.googleapis.com/v1/userinfo".into(),
            http: Http::default(),
            raw: false,
        }
    }

    pub fn auth(mut self, endpoint: impl Into<String>) -> Self {
        self.auth = endpoint.into();
        self
    }

    pub fn authorize(mut self, endpoint: impl Into<String>) -> Self {
        self.authorize = endpoint.into();
        self
    }

    pub fn userinfo(mut self, endpoint: impl Into<String>) -> Self {
        self.userinfo = endpoint.into();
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

    /// 构造 Google OAuth2 授权跳转链接
    pub fn authorize_url(&self, state: &str, redirect_uri: &str) -> Result<String> {
        let mut u = Url::parse(&self.authorize).map_err(|e| Error::Internal(e.to_string()))?;

        let scope = self
            .config
            .scope
            .as_deref()
            .unwrap_or("openid email profile");
        u.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", scope)
            .append_pair("state", state)
            .append_pair("access_type", "offline");

        Ok(u.to_string())
    }

    /// 从 Google userinfo 响应解析为标准化 Profile
    pub fn parse(user_json: &serde_json::Value) -> Result<Profile> {
        let sub = user_json["sub"]
            .as_str()
            .ok_or_else(|| Error::OAuthError("Missing Google sub identifier".into()))?
            .to_string();

        let name = user_json["name"].as_str().map(|s| s.to_string());
        let email = user_json["email"].as_str().map(|s| s.to_string());
        let avatar = user_json["picture"].as_str().map(|s| s.to_string());

        if sub.trim().is_empty() {
            return Err(Error::OAuthError("Missing google subject".into()));
        }
        Ok(Profile {
            provider: "google".into(),
            openid: sub,
            unionid: None,
            username: email.clone(),
            nickname: name,
            email,
            phone: None,
            avatar,
            raw: None,
        })
    }

    /// 用授权码获取统一身份。需要其他资料时，改用 profile。
    pub async fn exchange(&self, code: &str, redirect_uri: &str) -> Result<Identity> {
        self.profile(code, redirect_uri).await.map(Identity::from)
    }

    /// 获取详细资料。通过 profile.identity() 取身份，无需再次换码。
    pub async fn profile(&self, code: &str, redirect_uri: &str) -> Result<Profile> {
        let http = &self.http;
        let token_resp = http
            .post(format!("{}/token", self.auth.trim_end_matches('/')))?
            .form(&[
                ("client_id", self.config.client_id.as_str()),
                ("client_secret", self.config.client_secret.as_str()),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("grant_type", "authorization_code"),
            ])
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "Google token exchange error"))?;

        let token_json: serde_json::Value = crate::pkg::http::json(
            token_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "Google token HTTP error"))?,
            "Google token",
        )
        .await?;
        let access_token = token_json
            .get("access_token")
            .and_then(|value| value.as_str())
            .ok_or_else(|| {
                let message = token_json
                    .get("error_description")
                    .or_else(|| token_json.get("error"))
                    .and_then(|value| value.as_str())
                    .unwrap_or("missing access_token");
                Error::OAuthError(format!("Google token exchange failed: {message}"))
            })?;

        let user_resp = http
            .get(&self.userinfo)?
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "Google userinfo error"))?;
        let user_json: serde_json::Value = crate::pkg::http::json(
            user_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "Google userinfo HTTP error"))?,
            "Google userinfo",
        )
        .await?;
        let mut profile = Self::parse(&user_json)?;
        profile.raw = self.raw.then(|| raw(user_json));
        Ok(profile)
    }
}
