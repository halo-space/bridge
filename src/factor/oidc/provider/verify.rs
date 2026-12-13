use super::{Discovery, Profile, Provider};
use crate::error::{Error, Result};
use crate::factor::profile::raw;
use crate::token::JwkKey;
use crate::types::Identity;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::Value;

impl Provider {
    /// 只用传入的公钥验签。离线调用不发起网络请求。
    pub fn verify_id(
        &self,
        token: &str,
        discovery: &Discovery,
        nonce: Option<&str>,
    ) -> Result<Profile> {
        self.validate_issuer(discovery)?;
        let kid = Self::kid(token)?;
        let key = discovery.jwks.keys.iter().find(|key| key.kid == kid);
        self.verify(token, key, nonce)
    }

    pub(super) fn kid(token: &str) -> Result<String> {
        let header = decode_header(token)
            .map_err(|error| Error::OAuthError(format!("Invalid OIDC ID token header: {error}")))?;
        if header.alg != Algorithm::RS256 {
            return Err(Error::OAuthError("OIDC ID token must use RS256".into()));
        }
        let kid = header
            .kid
            .filter(|kid| !kid.trim().is_empty())
            .ok_or_else(|| Error::OAuthError("OIDC ID token missing kid".into()))?;
        Ok(kid)
    }

    pub(super) fn verify(
        &self,
        token: &str,
        key: Option<&JwkKey>,
        nonce: Option<&str>,
    ) -> Result<Profile> {
        let key = key
            .filter(|key| key.kty == "RSA" && key.alg == "RS256" && key.use_ == "sig")
            .ok_or_else(|| Error::OAuthError("OIDC signing key not found".into()))?;
        let n = key
            .n
            .as_deref()
            .ok_or_else(|| Error::OAuthError("OIDC signing key missing modulus".into()))?;
        let e = key
            .e
            .as_deref()
            .ok_or_else(|| Error::OAuthError("OIDC signing key missing exponent".into()))?;
        let decoding = DecodingKey::from_rsa_components(n, e)
            .map_err(|error| Error::OAuthError(format!("Invalid OIDC signing key: {error}")))?;
        let mut validation = Validation::new(Algorithm::RS256);
        // 只设置预期值时，缺失 iss 或 aud 的令牌可能跳过对应检查。
        validation.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        validation.set_issuer(&[self.config.issuer.as_str()]);
        validation.set_audience(&[self.config.client_id.as_str()]);
        validation.leeway = 0;
        validation.validate_exp = true;
        let data = decode::<Value>(token, &decoding, &validation)
            .map_err(|error| Error::OAuthError(format!("Invalid OIDC ID token: {error}")))?;
        if data.claims.get("iss").and_then(Value::as_str) != Some(self.config.issuer.as_str()) {
            return Err(Error::OAuthError("OIDC ID token issuer mismatch".into()));
        }
        let issued_at = data
            .claims
            .get("iat")
            .and_then(Value::as_i64)
            .ok_or_else(|| Error::OAuthError("OIDC ID token missing iat".into()))?;
        let now = crate::pkg::time::now();
        if issued_at > now.saturating_add(60) {
            return Err(Error::OAuthError(
                "OIDC ID token iat is in the future".into(),
            ));
        }
        if let Some(audience) = data.claims.get("aud").and_then(Value::as_array)
            && audience.len() > 1
            && data.claims.get("azp").and_then(Value::as_str)
                != Some(self.config.client_id.as_str())
        {
            return Err(Error::OAuthError(
                "OIDC ID token is missing a valid azp claim".into(),
            ));
        }
        if let Some(expected) = nonce
            && data.claims.get("nonce").and_then(Value::as_str) != Some(expected)
        {
            return Err(Error::OAuthError("OIDC ID token nonce mismatch".into()));
        }
        let identity = self
            .identity(&data.claims)
            .ok_or_else(|| Error::OAuthError("OIDC ID token missing sub".into()))?;
        let avatar = data.claims["picture"].as_str().map(str::to_owned);
        Ok(Profile::new(
            identity,
            avatar,
            self.raw.then(|| raw(data.claims)),
        ))
    }

    /// 只转换调用方已验证的声明。接收第三方令牌时使用 verify_id 或 exchange。
    pub fn identity(&self, claims: &Value) -> Option<Identity> {
        let subject = claims
            .get("sub")?
            .as_str()
            .filter(|sub| !sub.trim().is_empty())?;
        Some(Identity {
            provider: self.config.issuer.clone(),
            subject: subject.to_owned(),
            email: claims
                .get("email")
                .and_then(Value::as_str)
                .map(str::to_owned),
            phone: claims
                .get("phone_number")
                .and_then(Value::as_str)
                .map(str::to_owned),
            name: claims
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }
}
