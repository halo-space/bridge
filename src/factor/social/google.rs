use super::SocialProfile;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

#[derive(Clone, Serialize, Deserialize)]
pub struct GoogleConfig {
    pub client_id: String,
    #[serde(default, skip_serializing)]
    pub client_secret: String,
    pub scope: Option<String>,
}

pub struct Google {
    config: GoogleConfig,
    auth: String,
    authorize: String,
    userinfo: String,
    timeout: Duration,
}

impl Google {
    pub fn new(config: GoogleConfig) -> Self {
        Self {
            config,
            auth: "https://oauth2.googleapis.com".into(),
            authorize: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            userinfo: "https://openidconnect.googleapis.com/v1/userinfo".into(),
            timeout: crate::pkg::http::DEFAULT_TIMEOUT,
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

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_secs(1));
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

    /// 从 Google userinfo 响应解析为标准化 SocialProfile
    pub fn parse(user_json: &serde_json::Value) -> Result<SocialProfile> {
        let sub = user_json["sub"]
            .as_str()
            .ok_or_else(|| Error::OAuthError("Missing Google sub identifier".into()))?
            .to_string();

        let name = user_json["name"].as_str().map(|s| s.to_string());
        let email = user_json["email"].as_str().map(|s| s.to_string());
        let avatar = user_json["picture"].as_str().map(|s| s.to_string());

        Ok(SocialProfile {
            provider: "google".into(),
            openid: sub,
            unionid: None,
            username: email.clone(),
            nickname: name,
            email,
            phone: None,
            avatar,
            raw: Some(user_json.clone()),
        })
    }

    /// 使用 authorization_code 换取 access_token 并读取 Google userinfo。
    pub async fn exchange_code_for_profile(
        &self,
        code: &str,
        redirect_uri: &str,
    ) -> Result<SocialProfile> {
        let http = crate::pkg::http::client(self.timeout)?;
        let token_resp = http
            .post(format!("{}/token", self.auth.trim_end_matches('/')))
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
            .get(&self.userinfo)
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
        Self::parse(&user_json)
    }
}
