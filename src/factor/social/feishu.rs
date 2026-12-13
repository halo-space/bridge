use super::Profile;
use crate::error::{Error, Result};
use crate::factor::{http::Http, profile::raw};
use crate::types::Identity;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use url::Url;

#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    pub app_id: String,
    #[serde(default, skip_serializing)]
    pub app_secret: String,
}

pub struct Feishu {
    config: Config,
    api: String,
    http: Http,
    raw: bool,
}

impl Feishu {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            api: "https://open.feishu.cn".into(),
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

    /// 构造飞书网页登录跳转链接
    pub fn authorize_url(&self, state: &str, redirect_uri: &str) -> Result<String> {
        let mut u = Url::parse("https://passport.feishu.cn/suite/pas/oauth/authorize")
            .map_err(|e| Error::Internal(e.to_string()))?;

        u.query_pairs_mut()
            .append_pair("app_id", &self.config.app_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("state", state);

        Ok(u.to_string())
    }

    /// 从飞书 authen/v1/user_info 解析为标准化 Profile
    pub fn parse(user_json: &serde_json::Value) -> Result<Profile> {
        let data = if user_json.get("data").is_some() {
            &user_json["data"]
        } else {
            user_json
        };

        let open_id = data["open_id"]
            .as_str()
            .ok_or_else(|| Error::OAuthError("Missing Feishu open_id".into()))?
            .to_string();

        let union_id = data["union_id"].as_str().map(|s| s.to_string());
        let name = data["name"].as_str().map(|s| s.to_string());
        let email = data["email"].as_str().map(|s| s.to_string());
        let phone = data["mobile"].as_str().map(|s| s.to_string());
        let avatar = data["avatar_url"].as_str().map(|s| s.to_string());

        if open_id.trim().is_empty() {
            return Err(Error::OAuthError("Missing feishu subject".into()));
        }
        Ok(Profile {
            provider: "feishu".into(),
            openid: open_id,
            unionid: union_id,
            username: None,
            nickname: name,
            email,
            phone,
            avatar,
            raw: None,
        })
    }

    /// 用授权码获取统一身份。需要其他资料时，改用 profile。
    pub async fn exchange(&self, code: &str) -> Result<Identity> {
        self.profile(code).await.map(Identity::from)
    }

    /// 获取详细资料。通过 profile.identity() 取身份，无需再次换码。
    pub async fn profile(&self, code: &str) -> Result<Profile> {
        let http = &self.http;

        // 1. 获取 app_access_token
        let app_token_url = format!(
            "{}/open-apis/auth/v3/app_access_token/internal",
            self.api.trim_end_matches('/')
        );
        let app_body = serde_json::json!({
            "app_id": self.config.app_id,
            "app_secret": self.config.app_secret,
        });

        let app_resp = http
            .post(app_token_url)?
            .json(&app_body)
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "Feishu app_access_token error"))?;

        let app_json: serde_json::Value = crate::pkg::http::json(
            app_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "Feishu app token HTTP error"))?,
            "Feishu app token",
        )
        .await?;

        let app_access_token = app_json["app_access_token"].as_str().ok_or_else(|| {
            let message = app_json["msg"]
                .as_str()
                .or_else(|| app_json["message"].as_str())
                .unwrap_or("missing app_access_token");
            Error::OAuthError(format!("Feishu app token error: {message}"))
        })?;

        // 2. 换取 user_access_token
        let user_token_url = format!(
            "{}/open-apis/authen/v1/access_token",
            self.api.trim_end_matches('/')
        );
        let user_token_body = serde_json::json!({
            "grant_type": "authorization_code",
            "code": code,
        });

        let token_resp = http
            .post(user_token_url)?
            .header("Authorization", format!("Bearer {app_access_token}"))
            .json(&user_token_body)
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "Feishu user token error"))?;

        let token_json: serde_json::Value = crate::pkg::http::json(
            token_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "Feishu user token HTTP error"))?,
            "Feishu user token",
        )
        .await?;

        let user_access_token = token_json["data"]["access_token"].as_str().ok_or_else(|| {
            let msg = token_json["msg"]
                .as_str()
                .unwrap_or("missing user access_token");
            Error::OAuthError(format!("Feishu token exchange failed: {msg}"))
        })?;

        // 3. 拉取用户信息
        let user_info_url = format!(
            "{}/open-apis/authen/v1/user_info",
            self.api.trim_end_matches('/')
        );
        let user_resp = http
            .get(user_info_url)?
            .header("Authorization", format!("Bearer {user_access_token}"))
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "Feishu user_info error"))?;

        let user_json: serde_json::Value = crate::pkg::http::json(
            user_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "Feishu user info HTTP error"))?,
            "Feishu user info",
        )
        .await?;

        let mut profile = Self::parse(&user_json)?;
        profile.raw = self.raw.then(|| raw(user_json));
        Ok(profile)
    }
}
