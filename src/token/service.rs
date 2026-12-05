use super::claims::Claims;
use super::jwks::JwksResponse;
use crate::error::{Error, Result};
use crate::store::Secrets;
use crate::types::{Identity, User};
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};

pub struct Token {
    secret: String,
    rsa_private_pem: Option<String>,
    rsa_public_pem: Option<String>,
    rsa_public_keys: Option<JwksResponse>,
    issuer: String,
    access_token_ttl: i64,
    refresh_token_ttl: i64,
    key_id: Option<String>,
}

impl Token {
    pub fn new(
        secret: impl Into<String>,
        issuer: impl Into<String>,
        access_token_ttl: i64,
        refresh_token_ttl: i64,
    ) -> Self {
        Self {
            secret: secret.into(),
            rsa_private_pem: None,
            rsa_public_pem: None,
            rsa_public_keys: None,
            issuer: issuer.into(),
            access_token_ttl,
            refresh_token_ttl,
            key_id: None,
        }
    }

    /// 构造支持 RS256 非对称签名的 Token
    pub fn with_rsa_pem(
        issuer: impl Into<String>,
        access_token_ttl: i64,
        refresh_token_ttl: i64,
        private_pem: impl Into<String>,
        public_pem: impl Into<String>,
    ) -> Self {
        Self {
            secret: String::new(),
            rsa_private_pem: Some(private_pem.into()),
            rsa_public_pem: Some(public_pem.into()),
            rsa_public_keys: None,
            issuer: issuer.into(),
            access_token_ttl,
            refresh_token_ttl,
            key_id: None,
        }
    }

    /// 构造支持密钥轮换的 RS256 Token。
    ///
    /// `kid` 是当前签发密钥的编号，`keys` 可以同时包含当前和仍在有效期内的旧公钥。
    /// bridge 只按 Token Header 中的 `kid` 选择公钥，不生成、保存或轮换密钥。
    pub fn with_rsa_keys(
        issuer: impl Into<String>,
        access_token_ttl: i64,
        refresh_token_ttl: i64,
        private_pem: impl Into<String>,
        kid: impl Into<String>,
        keys: JwksResponse,
    ) -> Result<Self> {
        let kid = kid.into();
        validate_keys(&keys, &kid)?;
        Ok(Self {
            secret: String::new(),
            rsa_private_pem: Some(private_pem.into()),
            rsa_public_pem: None,
            rsa_public_keys: Some(keys),
            issuer: issuer.into(),
            access_token_ttl,
            refresh_token_ttl,
            key_id: Some(kid),
        })
    }

    /// 为 RS256 Token 设置与 JWKS 对应的密钥编号。
    pub fn kid(mut self, value: impl Into<String>) -> Self {
        self.key_id = Some(value.into());
        self
    }

    pub fn access_ttl(&self) -> i64 {
        self.access_token_ttl
    }

    pub fn refresh_ttl(&self) -> i64 {
        self.refresh_token_ttl
    }

    /// 为认证通过的用户签发标准 Access Token 与 Refresh Token (自动匹配 HS256 或 RS256)
    pub fn issue_tokens(
        &self,
        audience: impl Into<String>,
        user: &User,
    ) -> Result<(String, String)> {
        self.issue_tokens_with_claims(audience, user, None)
    }

    /// 签发携带自定义扩展 Claims 字段的 Tokens (支持工号、部门等动态 Claims)
    pub fn issue_tokens_with_claims(
        &self,
        audience: impl Into<String>,
        user: &User,
        custom_claims: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<(String, String)> {
        self.issue_identity_with_claims(audience, &user.identity(), None, custom_claims)
    }

    /// 为调用方提供的统一身份签发 Access Token 和 Refresh Token。
    pub fn issue_identity(
        &self,
        audience: impl Into<String>,
        identity: &Identity,
        scope: Option<String>,
    ) -> Result<(String, String)> {
        self.issue_identity_with_claims(audience, identity, scope, None)
    }

    /// 只签发 Access Token，不创建 Refresh Token。
    pub fn issue_access(
        &self,
        audience: impl Into<String>,
        identity: &Identity,
        scope: Option<String>,
    ) -> Result<String> {
        self.issue_access_subject(
            &identity.subject,
            identity.name.as_deref().or(identity.email.as_deref()),
            audience.into(),
            scope,
            None,
        )
    }

    /// 为统一身份签发带扩展 Claims 的 Access Token 和 Refresh Token。
    pub fn issue_identity_with_claims(
        &self,
        audience: impl Into<String>,
        identity: &Identity,
        scope: Option<String>,
        custom_claims: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<(String, String)> {
        self.issue_subject(
            &identity.subject,
            identity.name.as_deref().or(identity.email.as_deref()),
            audience.into(),
            scope,
            custom_claims,
            None,
        )
    }

    fn issue_subject(
        &self,
        subject: &str,
        username: Option<&str>,
        audience: String,
        scope: Option<String>,
        custom_claims: Option<serde_json::Map<String, serde_json::Value>>,
        refresh_iat: Option<i64>,
    ) -> Result<(String, String)> {
        self.validate_config()?;
        if subject.trim().is_empty() {
            return Err(Error::TokenError("Token subject cannot be empty".into()));
        }
        let audience = audience_value(audience)?;
        let custom_claims = validate_custom(custom_claims)?;
        let now = crate::pkg::time::now();
        let access_exp = now
            .checked_add(self.access_token_ttl)
            .ok_or_else(|| Error::TokenError("Access token TTL is too large".into()))?;
        let refresh_origin = refresh_iat.unwrap_or(now);
        let refresh_exp = refresh_origin
            .checked_add(self.refresh_token_ttl)
            .ok_or_else(|| Error::TokenError("Refresh token TTL is too large".into()))?;
        if refresh_exp <= now {
            return Err(Error::TokenError("Refresh token lifetime has ended".into()));
        }
        let username = username.unwrap_or(subject).to_string();

        // 1. Access Token（携带身份载荷和自定义扩展字段）
        let access_claims = Claims {
            kind: "access".into(),
            sub: subject.to_string(),
            iss: self.issuer.clone(),
            aud: Some(audience.clone()),
            exp: access_exp,
            iat: now,
            nbf: now,
            jti: uuid::Uuid::new_v4().to_string(),
            username: username.clone(),
            scope: scope.clone(),
            custom: custom_claims.clone(),
        };

        // 2. Refresh Token。refresh_iat 固定整条轮换链的起点，避免无限滑动续期。
        let mut refresh_custom = custom_claims.clone();
        refresh_custom.insert(
            "refresh_iat".into(),
            serde_json::Value::Number(refresh_origin.into()),
        );
        let refresh_claims = Claims {
            kind: "refresh".into(),
            sub: subject.to_string(),
            iss: self.issuer.clone(),
            aud: Some(audience),
            exp: refresh_exp,
            iat: now,
            nbf: now,
            jti: uuid::Uuid::new_v4().to_string(),
            username,
            scope,
            custom: refresh_custom,
        };

        let (access_token, refresh_token) = if let Some(ref priv_pem) = self.rsa_private_pem {
            let key = EncodingKey::from_rsa_pem(priv_pem.as_bytes())
                .map_err(|e| Error::TokenError(format!("Invalid RSA private key: {e}")))?;
            let mut header = Header::new(Algorithm::RS256);
            header.kid = self.key_id.clone();

            let at = encode(&header, &access_claims, &key)
                .map_err(|e| Error::TokenError(e.to_string()))?;
            let rt = encode(&header, &refresh_claims, &key)
                .map_err(|e| Error::TokenError(e.to_string()))?;
            (at, rt)
        } else {
            let key = EncodingKey::from_secret(self.secret.as_bytes());
            let header = Header::default();

            let at = encode(&header, &access_claims, &key)
                .map_err(|e| Error::TokenError(e.to_string()))?;
            let rt = encode(&header, &refresh_claims, &key)
                .map_err(|e| Error::TokenError(e.to_string()))?;
            (at, rt)
        };

        Ok((access_token, refresh_token))
    }

    fn issue_access_subject(
        &self,
        subject: &str,
        username: Option<&str>,
        audience: String,
        scope: Option<String>,
        custom_claims: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<String> {
        self.validate_signing_config()?;
        if subject.trim().is_empty() {
            return Err(Error::TokenError("Token subject cannot be empty".into()));
        }
        let audience = audience_value(audience)?;
        let now = crate::pkg::time::now();
        let expires_at = now
            .checked_add(self.access_token_ttl)
            .ok_or_else(|| Error::TokenError("Access token TTL is too large".into()))?;
        let claims = Claims {
            kind: "access".into(),
            sub: subject.to_string(),
            iss: self.issuer.clone(),
            aud: Some(audience),
            exp: expires_at,
            iat: now,
            nbf: now,
            jti: uuid::Uuid::new_v4().to_string(),
            username: username.unwrap_or(subject).to_string(),
            scope,
            custom: validate_custom(custom_claims)?,
        };
        if let Some(ref private) = self.rsa_private_pem {
            let key = EncodingKey::from_rsa_pem(private.as_bytes())
                .map_err(|e| Error::TokenError(format!("Invalid RSA private key: {e}")))?;
            let mut header = Header::new(Algorithm::RS256);
            header.kid = self.key_id.clone();
            encode(&header, &claims, &key).map_err(|e| Error::TokenError(e.to_string()))
        } else {
            encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret(self.secret.as_bytes()),
            )
            .map_err(|e| Error::TokenError(e.to_string()))
        }
    }

    /// 校验并解析指定应用的 Access Token。
    pub fn verify_access(&self, audience: &str, token: &str) -> Result<Claims> {
        let claims = self.verify(token)?;
        if claims.kind != "access" {
            return Err(Error::TokenError("Expected access token".into()));
        }
        if claims.aud.as_deref() != Some(audience) {
            return Err(Error::TokenError("Invalid access token audience".into()));
        }
        Ok(claims)
    }

    /// 校验指定应用的 Refresh Token。
    pub fn verify_refresh(&self, audience: &str, token: &str) -> Result<Claims> {
        let claims = self.verify(token)?;
        if claims.kind != "refresh" {
            return Err(Error::TokenError("Expected refresh token".into()));
        }
        if claims.aud.as_deref() != Some(audience) {
            return Err(Error::TokenError("Invalid refresh token audience".into()));
        }
        Ok(claims)
    }

    pub fn issue_id_token(
        &self,
        audience: String,
        user: &User,
        nonce: Option<String>,
    ) -> Result<String> {
        self.issue_id_identity(audience, &user.identity(), nonce, None)
    }

    /// 为调用方提供的统一身份签发 ID Token。
    pub fn issue_id_identity(
        &self,
        audience: String,
        identity: &Identity,
        nonce: Option<String>,
        scope: Option<String>,
    ) -> Result<String> {
        self.issue_id_subject(
            &identity.subject,
            identity.name.as_deref().or(identity.email.as_deref()),
            audience,
            nonce,
            scope,
        )
    }

    fn issue_id_subject(
        &self,
        subject: &str,
        username: Option<&str>,
        audience: String,
        nonce: Option<String>,
        scope: Option<String>,
    ) -> Result<String> {
        self.validate_signing_config()?;
        if subject.trim().is_empty() {
            return Err(Error::TokenError("Token subject cannot be empty".into()));
        }
        let audience = audience_value(audience)?;
        let now = crate::pkg::time::now();
        let expires_at = now
            .checked_add(self.access_token_ttl)
            .ok_or_else(|| Error::TokenError("ID token TTL is too large".into()))?;
        let mut custom = serde_json::Map::new();
        if let Some(nonce) = nonce {
            custom.insert("nonce".into(), serde_json::Value::String(nonce));
        }
        let claims = Claims {
            kind: "id".into(),
            sub: subject.to_string(),
            iss: self.issuer.clone(),
            aud: Some(audience),
            exp: expires_at,
            iat: now,
            nbf: now,
            jti: uuid::Uuid::new_v4().to_string(),
            username: username.unwrap_or(subject).to_string(),
            scope,
            custom,
        };
        if let Some(ref private) = self.rsa_private_pem {
            let key = EncodingKey::from_rsa_pem(private.as_bytes())
                .map_err(|e| Error::TokenError(format!("Invalid RSA private key: {e}")))?;
            let mut header = Header::new(Algorithm::RS256);
            header.kid = self.key_id.clone();
            encode(&header, &claims, &key).map_err(|e| Error::TokenError(e.to_string()))
        } else {
            encode(
                &Header::default(),
                &claims,
                &EncodingKey::from_secret(self.secret.as_bytes()),
            )
            .map_err(|e| Error::TokenError(e.to_string()))
        }
    }

    pub fn verify_id(&self, audience: &str, token: &str, nonce: Option<&str>) -> Result<Claims> {
        let claims = self.verify(token)?;
        if claims.kind != "id" || claims.aud.as_deref() != Some(audience) {
            return Err(Error::TokenError("Invalid ID token".into()));
        }
        if let Some(expected) = nonce {
            let actual = claims.custom.get("nonce").and_then(|v| v.as_str());
            if actual != Some(expected) {
                return Err(Error::TokenError("Invalid ID token nonce".into()));
            }
        }
        Ok(claims)
    }

    /// 根据已经验证的 Claims 重新签发 ID Token。
    pub fn issue_id_claims(&self, audience: String, claims: &Claims) -> Result<String> {
        let nonce = claims
            .custom
            .get("nonce")
            .and_then(|value| value.as_str())
            .map(str::to_string);
        self.issue_id_subject(
            &claims.sub,
            Some(&claims.username),
            audience,
            nonce,
            claims.scope.clone(),
        )
    }

    pub async fn verify_live<K: Secrets>(
        &self,
        audience: &str,
        kv: &K,
        token: &str,
    ) -> Result<Claims> {
        let claims = self.verify_access(audience, token)?;
        if kv.get(&crate::token::revoke_key(token)).await?.is_some() {
            return Err(Error::TokenError("Token revoked".into()));
        }
        Ok(claims)
    }

    /// 根据已经验证的 Refresh Token Claims 签发轮换后的 Token。
    pub(crate) fn renew_claims(&self, claims: &Claims) -> Result<(String, String)> {
        if claims.kind != "refresh" {
            return Err(Error::TokenError("Expected refresh claims".into()));
        }
        let origin = claims
            .custom
            .get("refresh_iat")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(claims.iat);
        let now = crate::pkg::time::now();
        if origin > now {
            return Err(Error::TokenError(
                "Refresh token origin is in the future".into(),
            ));
        }
        let mut custom_claims = claims.custom.clone();
        custom_claims.remove("refresh_iat");
        let audience = claims
            .aud
            .clone()
            .ok_or_else(|| Error::TokenError("Refresh token audience is missing".into()))?;
        self.issue_subject(
            &claims.sub,
            Some(&claims.username),
            audience,
            claims.scope.clone(),
            Some(custom_claims),
            Some(origin),
        )
    }

    fn verify(&self, token: &str) -> Result<Claims> {
        self.validate_signing_config()?;
        let alg = if self.rsa_public_pem.is_some() || self.rsa_public_keys.is_some() {
            Algorithm::RS256
        } else {
            Algorithm::HS256
        };

        let mut validation = Validation::new(alg);
        validation.set_issuer(&[&self.issuer]);
        validation.validate_exp = true;
        validation.validate_aud = false;

        let token_data = if let Some(ref keys) = self.rsa_public_keys {
            let header = decode_header(token)
                .map_err(|error| Error::TokenError(format!("Invalid token header: {error}")))?;
            if header.alg != Algorithm::RS256 {
                return Err(Error::TokenError("Token must use RS256".into()));
            }
            let kid = header
                .kid
                .as_deref()
                .ok_or_else(|| Error::TokenError("Token is missing kid".into()))?;
            let key = keys
                .keys
                .iter()
                .find(|key| key.kid == kid)
                .ok_or_else(|| Error::TokenError("RSA signing key not found".into()))?;
            let n = key
                .n
                .as_deref()
                .ok_or_else(|| Error::TokenError("RSA signing key is missing modulus".into()))?;
            let e = key
                .e
                .as_deref()
                .ok_or_else(|| Error::TokenError("RSA signing key is missing exponent".into()))?;
            let decoding = DecodingKey::from_rsa_components(n, e)
                .map_err(|error| Error::TokenError(format!("Invalid RSA signing key: {error}")))?;
            decode::<Claims>(token, &decoding, &validation)
        } else if let Some(ref pub_pem) = self.rsa_public_pem {
            let key = DecodingKey::from_rsa_pem(pub_pem.as_bytes())
                .map_err(|e| Error::TokenError(format!("Invalid RSA public key: {e}")))?;
            decode::<Claims>(token, &key, &validation)
        } else {
            let key = DecodingKey::from_secret(self.secret.as_bytes());
            decode::<Claims>(token, &key, &validation)
        }
        .map_err(|e| Error::TokenError(e.to_string()))?;

        Ok(token_data.claims)
    }

    fn validate_config(&self) -> Result<()> {
        self.validate_signing_config()?;
        if self.refresh_token_ttl <= 0 {
            return Err(Error::TokenError(
                "Refresh token TTL must be positive".into(),
            ));
        }
        Ok(())
    }

    fn validate_signing_config(&self) -> Result<()> {
        if self.issuer.trim().is_empty() {
            return Err(Error::TokenError("Token issuer cannot be empty".into()));
        }
        if self.access_token_ttl <= 0 {
            return Err(Error::TokenError(
                "Access token TTL must be positive".into(),
            ));
        }
        if self.rsa_public_keys.is_some() {
            if self.rsa_private_pem.is_none() {
                return Err(Error::TokenError(
                    "RSA private key is required with a public key set".into(),
                ));
            }
            if self.rsa_public_pem.is_some() || self.key_id.is_none() {
                return Err(Error::TokenError(
                    "RSA key set requires a private key and active kid".into(),
                ));
            }
            return Ok(());
        }
        match (&self.rsa_private_pem, &self.rsa_public_pem) {
            (Some(_), Some(_)) => Ok(()),
            (Some(_), None) | (None, Some(_)) => Err(Error::TokenError(
                "RSA private and public keys must be provided together".into(),
            )),
            (None, None) if self.secret.trim().len() < 32 => Err(Error::TokenError(
                "HS256 secret must contain at least 32 characters".into(),
            )),
            (None, None) => Ok(()),
        }
    }
}

fn validate_keys(keys: &JwksResponse, active: &str) -> Result<()> {
    if active.trim().is_empty() {
        return Err(Error::TokenError("RSA key id cannot be empty".into()));
    }
    if keys.keys.is_empty() {
        return Err(Error::TokenError(
            "RSA public key set cannot be empty".into(),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for key in &keys.keys {
        if key.kty != "RSA" || key.alg != "RS256" || key.use_ != "sig" {
            return Err(Error::TokenError(
                "RSA public key set contains an unsupported key".into(),
            ));
        }
        if key.kid.trim().is_empty() || !seen.insert(key.kid.as_str()) {
            return Err(Error::TokenError(
                "RSA public key set contains a duplicate or empty kid".into(),
            ));
        }
        if key.n.as_deref().is_none_or(str::is_empty) || key.e.as_deref().is_none_or(str::is_empty)
        {
            return Err(Error::TokenError(
                "RSA public key set contains an incomplete key".into(),
            ));
        }
    }
    if !seen.contains(active) {
        return Err(Error::TokenError(
            "Active RSA key is missing from the public key set".into(),
        ));
    }
    Ok(())
}

fn validate_custom(
    claims: Option<serde_json::Map<String, serde_json::Value>>,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    let claims = claims.unwrap_or_default();
    for key in claims.keys() {
        if matches!(
            key.as_str(),
            "kind"
                | "sub"
                | "iss"
                | "aud"
                | "exp"
                | "iat"
                | "nbf"
                | "jti"
                | "username"
                | "scope"
                | "refresh_iat"
        ) {
            return Err(Error::TokenError(format!(
                "Custom claim uses a reserved name: {key}"
            )));
        }
    }
    let size = serde_json::to_vec(&claims)
        .map_err(|error| Error::TokenError(format!("Invalid custom claims: {error}")))?
        .len();
    if size > 16 * 1024 {
        return Err(Error::TokenError("Custom claims are too large".into()));
    }
    Ok(claims)
}

fn audience_value(value: String) -> Result<String> {
    let value = value.trim().to_string();
    if value.is_empty() {
        return Err(Error::TokenError("Token audience cannot be empty".into()));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn refuses_refresh_after_absolute_lifetime() {
        let token = Token::new("refresh-secret-32-bytes-long-enough", "halo", 60, 5);
        let claims = Claims {
            kind: "refresh".into(),
            sub: "subject".into(),
            iss: "halo".into(),
            aud: Some("client".into()),
            exp: crate::pkg::time::now() + 60,
            iat: crate::pkg::time::now(),
            nbf: crate::pkg::time::now(),
            jti: "jti".into(),
            username: "subject".into(),
            scope: None,
            custom: serde_json::Map::from_iter([(
                "refresh_iat".into(),
                json!(crate::pkg::time::now() - 10),
            )]),
        };
        assert!(token.renew_claims(&claims).is_err());
    }

    #[test]
    fn access_only_issue_does_not_require_refresh_configuration() {
        let token = Token::new("access-secret-32-bytes-long-enough", "halo", 60, 0);
        let identity = Identity::new("local", "subject");
        let access = token
            .issue_access("app", &identity, Some("openid".into()))
            .unwrap();

        let claims = token.verify_access("app", &access).unwrap();
        assert_eq!(claims.kind, "access");
        assert_eq!(claims.aud.as_deref(), Some("app"));
        assert!(token.verify_access("other-app", &access).is_err());
        assert!(token.issue_access("", &identity, None).is_err());
    }

    #[test]
    fn refresh_keeps_custom_claims() {
        let token = Token::new("refresh-secret-32-bytes-long-enough", "halo", 60, 300);
        let identity = Identity::new("local", "subject");
        let custom = serde_json::Map::from_iter([("department".into(), json!("security"))]);
        let (_, refresh) = token
            .issue_identity_with_claims("app", &identity, None, Some(custom))
            .unwrap();
        let claims = token.verify_refresh("app", &refresh).unwrap();

        assert_eq!(
            claims
                .custom
                .get("department")
                .and_then(|value| value.as_str()),
            Some("security")
        );
        let (access, _) = token.renew_claims(&claims).unwrap();
        let renewed = token.verify_access("app", &access).unwrap();
        assert_eq!(
            renewed
                .custom
                .get("department")
                .and_then(|value| value.as_str()),
            Some("security")
        );
    }
}
