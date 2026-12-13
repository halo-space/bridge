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
    pub scope: Option<String>,
}

pub struct Wechat {
    config: Config,
    api: String,
    http: Http,
    raw: bool,
}

impl Wechat {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            api: "https://api.weixin.qq.com".into(),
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

    /// 构造微信扫码登录跳转链接 (PC 网站应用 snsapi_login)
    pub fn authorize_url(&self, state: &str, redirect_uri: &str) -> Result<String> {
        let mut u = Url::parse("https://open.weixin.qq.com/connect/qrconnect")
            .map_err(|e| Error::Internal(e.to_string()))?;

        let scope = self.config.scope.as_deref().unwrap_or("snsapi_login");
        u.query_pairs_mut()
            .append_pair("appid", &self.config.app_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", scope)
            .append_pair("state", state);

        Ok(format!("{}#wechat_redirect", u))
    }

    /// 从微信 sns/userinfo 响应解析为标准化 Profile
    pub fn parse(user_json: &serde_json::Value) -> Result<Profile> {
        let openid = user_json["openid"]
            .as_str()
            .ok_or_else(|| Error::OAuthError("Missing WeChat openid".into()))?
            .to_string();

        let unionid = user_json["unionid"].as_str().map(|s| s.to_string());
        let nickname = user_json["nickname"].as_str().map(|s| s.to_string());
        let avatar = user_json["headimgurl"].as_str().map(|s| s.to_string());

        if openid.trim().is_empty() {
            return Err(Error::OAuthError("Missing wechat subject".into()));
        }
        Ok(Profile {
            provider: "wechat".into(),
            openid,
            unionid,
            username: None,
            nickname,
            email: None,
            phone: None,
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
        let mut token_url = Url::parse(&format!(
            "{}/sns/oauth2/access_token",
            self.api.trim_end_matches('/')
        ))
        .map_err(|e| Error::Internal(e.to_string()))?;
        token_url
            .query_pairs_mut()
            .append_pair("appid", &self.config.app_id)
            .append_pair("secret", &self.config.app_secret)
            .append_pair("code", code)
            .append_pair("grant_type", "authorization_code");
        let token_resp = http
            .get(token_url)?
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "WeChat token exchange error"))?;

        let token_json: serde_json::Value = crate::pkg::http::json(
            token_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "WeChat token HTTP error"))?,
            "WeChat token",
        )
        .await?;
        if token_json
            .get("errcode")
            .and_then(|value| value.as_i64())
            .unwrap_or(0)
            != 0
        {
            let message = token_json
                .get("errmsg")
                .and_then(|value| value.as_str())
                .unwrap_or("token exchange failed");
            return Err(Error::OAuthError(format!(
                "WeChat token exchange failed: {message}"
            )));
        }

        let access_token = token_json
            .get("access_token")
            .and_then(|value| value.as_str())
            .ok_or_else(|| Error::OAuthError("Missing WeChat access_token".into()))?;
        let openid = token_json
            .get("openid")
            .and_then(|value| value.as_str())
            .ok_or_else(|| Error::OAuthError("Missing WeChat openid".into()))?;

        let mut user_url = Url::parse(&format!("{}/sns/userinfo", self.api.trim_end_matches('/')))
            .map_err(|e| Error::Internal(e.to_string()))?;
        user_url
            .query_pairs_mut()
            .append_pair("access_token", access_token)
            .append_pair("openid", openid)
            .append_pair("lang", "zh_CN");
        let user_resp = http
            .get(user_url)?
            .send()
            .await
            .map_err(|e| crate::pkg::http::provider(e, "WeChat userinfo error"))?;
        let user_json: serde_json::Value = crate::pkg::http::json(
            user_resp
                .error_for_status()
                .map_err(|e| crate::pkg::http::provider(e, "WeChat userinfo HTTP error"))?,
            "WeChat userinfo",
        )
        .await?;
        if user_json
            .get("errcode")
            .and_then(|value| value.as_i64())
            .unwrap_or(0)
            != 0
        {
            let message = user_json
                .get("errmsg")
                .and_then(|value| value.as_str())
                .unwrap_or("userinfo request failed");
            return Err(Error::OAuthError(format!(
                "WeChat userinfo failed: {message}"
            )));
        }
        let mut profile = Self::parse(&user_json)?;
        if profile.openid != openid {
            return Err(Error::OAuthError("WeChat user identifier mismatch".into()));
        }
        profile.raw = self.raw.then(|| raw(user_json));
        Ok(profile)
    }
}
