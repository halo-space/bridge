use super::Provider;
use crate::error::{Error, Result};
#[cfg(feature = "oidc")]
use crate::pkg::http;
use crate::token::JwksResponse;
use serde::{Deserialize, Serialize};

/// 外部 OIDC Provider 的 Discovery 文档和已读取的签名密钥。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub jwks: JwksResponse,
}

impl Provider {
    pub(super) fn validate_issuer(&self, discovery: &Discovery) -> Result<()> {
        if discovery.issuer.is_empty() || discovery.issuer != self.config.issuer {
            return Err(Error::OAuthError("OIDC discovery issuer mismatch".into()));
        }
        Ok(())
    }

    /// 读取配置和公钥。调用方负责缓存、有效期和更新时机。
    #[cfg(feature = "oidc")]
    pub async fn discovery(&self) -> Result<Discovery> {
        let endpoint = self.config.discovery_endpoint.clone().unwrap_or_else(|| {
            format!(
                "{}/.well-known/openid-configuration",
                self.config.issuer.trim_end_matches('/')
            )
        });
        let response = self
            .http
            .get(endpoint)?
            .send()
            .await
            .map_err(|error| http::provider(error, "OIDC discovery request failed"))?
            .error_for_status()
            .map_err(|error| http::provider(error, "OIDC discovery HTTP error"))?;
        let mut document: Discovery = http::json(response, "OIDC discovery").await?;
        self.validate_issuer(&document)?;
        // 网络返回的配置和调用方缓存的快照使用同一结构，首次读取始终单独获取公钥。
        document.jwks = self.keys(&document).await?;
        Ok(document)
    }

    #[cfg(feature = "oidc")]
    pub(super) async fn keys(&self, discovery: &Discovery) -> Result<JwksResponse> {
        let endpoint = self
            .config
            .jwks_endpoint
            .as_ref()
            .unwrap_or(&discovery.jwks_uri);
        let response = self
            .http
            .get(endpoint)?
            .send()
            .await
            .map_err(|error| http::provider(error, "OIDC JWKS request failed"))?
            .error_for_status()
            .map_err(|error| http::provider(error, "OIDC JWKS HTTP error"))?;
        http::json(response, "OIDC JWKS").await
    }
}
