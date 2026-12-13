use super::{Discovery, Profile, Provider};
use crate::error::{Error, Result};
use crate::pkg::http;
use crate::types::Identity;
use serde::Deserialize;

#[derive(Deserialize)]
struct Response {
    id_token: Option<String>,
}

impl Provider {
    /// 读取身份源配置，用一次授权码换取已验证的身份。
    pub async fn exchange(
        &self,
        code: &str,
        redirect_uri: &str,
        verifier: Option<&str>,
        nonce: Option<&str>,
    ) -> Result<Identity> {
        self.profile(code, redirect_uri, verifier, nonce)
            .await
            .map(Identity::from)
    }

    /// 复用调用方提供的配置和公钥。
    pub async fn exchange_with(
        &self,
        discovery: &Discovery,
        code: &str,
        redirect_uri: &str,
        verifier: Option<&str>,
        nonce: Option<&str>,
    ) -> Result<Identity> {
        self.profile_with(discovery, code, redirect_uri, verifier, nonce)
            .await
            .map(Identity::from)
    }

    /// 获取已验证的详细资料。取身份时使用 profile.identity()，不要再次换码。
    pub async fn profile(
        &self,
        code: &str,
        redirect_uri: &str,
        verifier: Option<&str>,
        nonce: Option<&str>,
    ) -> Result<Profile> {
        let discovery = self.discovery().await?;
        self.profile_with(&discovery, code, redirect_uri, verifier, nonce)
            .await
    }

    /// 只在签名密钥编号未知时重取一次公钥，不重复使用授权码或修改调用方的快照。
    pub async fn profile_with(
        &self,
        discovery: &Discovery,
        code: &str,
        redirect_uri: &str,
        verifier: Option<&str>,
        nonce: Option<&str>,
    ) -> Result<Profile> {
        self.validate_issuer(discovery)?;
        let endpoint = self
            .config
            .token_endpoint
            .as_ref()
            .unwrap_or(&discovery.token_endpoint);
        let token = self.token(endpoint, code, redirect_uri, verifier).await?;
        let kid = Self::kid(&token)?;
        if let Some(key) = discovery.jwks.keys.iter().find(|key| key.kid == kid) {
            return self.verify(&token, Some(key), nonce);
        }
        let keys = self.keys(discovery).await?;
        self.verify(&token, keys.keys.iter().find(|key| key.kid == kid), nonce)
    }

    async fn token(
        &self,
        endpoint: &str,
        code: &str,
        redirect_uri: &str,
        verifier: Option<&str>,
    ) -> Result<String> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", self.config.client_id.as_str()),
        ];
        if !self.config.client_secret.is_empty() {
            form.push(("client_secret", self.config.client_secret.as_str()));
        }
        if let Some(value) = verifier {
            form.push(("code_verifier", value));
        }
        let response = self
            .http
            .post(endpoint)?
            .form(&form)
            .send()
            .await
            .map_err(|error| http::provider(error, "OIDC token request failed"))?
            .error_for_status()
            .map_err(|error| http::provider(error, "OIDC token HTTP error"))?;
        let body: Response = http::json(response, "OIDC token").await?;
        body.id_token
            .ok_or_else(|| Error::OAuthError("OIDC token response missing id_token".into()))
    }
}
