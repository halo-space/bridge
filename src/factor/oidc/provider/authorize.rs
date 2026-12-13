use super::{Discovery, Provider};
use crate::error::{Error, Result};
use url::Url;

impl Provider {
    /// 构造第三方 OIDC 授权地址。state、nonce 和 PKCE verifier 由调用方保存。
    pub fn authorize_url(
        &self,
        state: &str,
        redirect_uri: &str,
        nonce: Option<&str>,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
    ) -> Result<String> {
        let endpoint = self
            .config
            .authorization_endpoint
            .clone()
            .unwrap_or_else(|| format!("{}/authorize", self.config.issuer.trim_end_matches('/')));
        self.url(
            &endpoint,
            state,
            redirect_uri,
            nonce,
            code_challenge,
            code_challenge_method,
        )
    }

    fn url(
        &self,
        endpoint: &str,
        state: &str,
        redirect_uri: &str,
        nonce: Option<&str>,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
    ) -> Result<String> {
        match (code_challenge, code_challenge_method) {
            (Some(_), Some("S256")) | (None, None) => {}
            _ => return Err(Error::InvalidPkce),
        }
        let mut url = Url::parse(endpoint).map_err(|error| Error::OAuthError(error.to_string()))?;
        let scope = self
            .config
            .scope
            .as_deref()
            .unwrap_or("openid profile email");
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", scope)
            .append_pair("state", state);
        if let Some(value) = nonce {
            url.query_pairs_mut().append_pair("nonce", value);
        }
        if let Some(value) = code_challenge {
            url.query_pairs_mut().append_pair("code_challenge", value);
        }
        if let Some(value) = code_challenge_method {
            url.query_pairs_mut()
                .append_pair("code_challenge_method", value);
        }
        Ok(url.to_string())
    }

    /// 使用已读取的 Discovery 文档构造授权地址。
    pub fn authorize_url_with(
        &self,
        discovery: &Discovery,
        state: &str,
        redirect_uri: &str,
        nonce: Option<&str>,
        code_challenge: Option<&str>,
        code_challenge_method: Option<&str>,
    ) -> Result<String> {
        self.validate_issuer(discovery)?;
        self.url(
            &discovery.authorization_endpoint,
            state,
            redirect_uri,
            nonce,
            code_challenge,
            code_challenge_method,
        )
    }
}
