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

pub struct Github {
    config: Config,
    auth: String,
    api: String,
    http: Http,
    raw: bool,
}

impl Github {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            auth: "https://github.com".into(),
            api: "https://api.github.com".into(),
            http: Http::default(),
            raw: false,
        }
    }

    pub fn auth(mut self, endpoint: impl Into<String>) -> Self {
        self.auth = endpoint.into();
        self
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

    /// 构造 GitHub OAuth 授权重定向跳转 URL
    pub fn authorize_url(&self, state: &str, redirect_uri: &str) -> Result<String> {
        let mut u = Url::parse(&format!(
            "{}/login/oauth/authorize",
            self.auth.trim_end_matches('/')
        ))
        .map_err(|e| Error::Internal(e.to_string()))?;

        let scope = self
            .config
            .scope
            .as_deref()
            .unwrap_or("read:user,user:email");
        u.query_pairs_mut()
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", scope)
            .append_pair("state", state);

        Ok(u.to_string())
    }

    /// 从 GitHub API 返回的用户信息解析为标准化 Profile
    pub fn parse(user_json: &serde_json::Value) -> Result<Profile> {
        let id = user_json["id"]
            .as_i64()
            .map(|i| i.to_string())
            .or_else(|| user_json["id"].as_str().map(|s| s.to_string()))
            .ok_or_else(|| Error::OAuthError("Missing GitHub user id".into()))?;

        let login = user_json["login"].as_str().map(|s| s.to_string());
        let name = user_json["name"].as_str().map(|s| s.to_string());
        let email = user_json["email"].as_str().map(|s| s.to_string());
        let avatar = user_json["avatar_url"].as_str().map(|s| s.to_string());

        if id.trim().is_empty() {
            return Err(Error::OAuthError("Missing github subject".into()));
        }
        Ok(Profile {
            provider: "github".into(),
            openid: id,
            unionid: None,
            username: login.clone(),
            nickname: name.or(login),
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

        // 1. 换取 access_token
        let token_url = format!(
            "{}/login/oauth/access_token",
            self.auth.trim_end_matches('/')
        );
        let params = [
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
            ("code", code),
            ("redirect_uri", redirect_uri),
        ];

        let token_resp = http
            .post(token_url)?
            .header("Accept", "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "GitHub token exchange network error"))?;

        let token_json: serde_json::Value = crate::pkg::http::json(
            token_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "GitHub token HTTP error"))?,
            "GitHub token",
        )
        .await?;

        let access_token = token_json["access_token"].as_str().ok_or_else(|| {
            let err = token_json["error_description"]
                .as_str()
                .or_else(|| token_json["error"].as_str())
                .unwrap_or("missing access_token");
            Error::OAuthError(format!("GitHub token error: {err}"))
        })?;

        // 2. 拉取用户信息
        let user_resp = http
            .get(format!("{}/user", self.api.trim_end_matches('/')))?
            .header("Authorization", format!("Bearer {access_token}"))
            .header("User-Agent", "Halo-Bridge")
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "GitHub user fetch network error"))?;

        let user_json: serde_json::Value = crate::pkg::http::json(
            user_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "GitHub user HTTP error"))?,
            "GitHub user",
        )
        .await?;

        let mut profile = Self::parse(&user_json)?;
        // 备用邮箱只补充标准字段，不改写用户资料原文。
        if profile.email.is_none()
            && let Ok(emails_resp) = http
                .get(format!("{}/user/emails", self.api.trim_end_matches('/')))?
                .header("Authorization", format!("Bearer {access_token}"))
                .header("User-Agent", "Halo-Bridge")
                .header("Accept", "application/json")
                .send()
                .await
            && let Ok(emails_resp) = emails_resp.error_for_status()
            && let Ok(emails_json) =
                crate::pkg::http::json::<serde_json::Value>(emails_resp, "GitHub emails").await
            && let Some(arr) = emails_json.as_array()
        {
            let primary_email = arr
                .iter()
                .find(|e| e["primary"].as_bool().unwrap_or(false))
                .and_then(|e| e["email"].as_str())
                .or_else(|| arr.first().and_then(|e| e["email"].as_str()));
            if let Some(em) = primary_email {
                profile.email = Some(em.to_owned());
            }
        }

        profile.raw = self.raw.then(|| raw(user_json));
        Ok(profile)
    }
}
