use super::*;
use crate::factor::oidc::server::TokenResponse;
use uuid::Uuid;

impl Flow {
    /// 校验并处理 Refresh Token 换发 (grant_type=refresh_token)
    pub async fn refresh_token<C: Clients, K: Secrets>(
        client_store: &C,
        token: &Token,
        kv: &K,
        req: &TokenRequest,
    ) -> Result<TokenResponse> {
        if req.grant_type != "refresh_token" {
            return Err(Error::TokenError(
                "Invalid grant_type, expected refresh_token".to_string(),
            ));
        }

        let refresh_token = req
            .refresh_token
            .as_deref()
            .ok_or_else(|| Error::TokenError("Missing refresh_token parameter".to_string()))?;

        // 验证客户端合法性与凭证
        let client = client_store
            .find_client(&req.client_id)
            .await?
            .ok_or_else(|| Error::InvalidClient(req.client_id.clone()))?;

        if !client.is_public {
            match (client.client_secret, &req.client_secret) {
                (Some(expected), Some(actual)) if super::secret_eq(&expected, actual) => {}
                _ => return Err(Error::InvalidClient("Client secret invalid".to_string())),
            }
        }

        if !client
            .grant_types
            .iter()
            .any(|grant| grant == "refresh_token")
        {
            return Err(Error::InvalidClient(
                "Refresh token grant is disabled".into(),
            ));
        }

        let mut claims = token
            .verify_refresh(&req.client_id, refresh_token)
            .map_err(|error| match error {
                Error::TokenError(message) if message == "Invalid refresh token audience" => {
                    Error::InvalidClient("Refresh token client mismatch".into())
                }
                error => error,
            })?;
        if Self::is_token_revoked(kv, refresh_token).await? {
            return Err(Error::TokenError("Refresh token revoked".into()));
        }

        // 续期只能保留原授权与客户端当前允许范围的交集，不追加新权限。
        if let Some(scope) = &claims.scope {
            let allowed: std::collections::HashSet<_> = client.scope.split_whitespace().collect();
            let retained = scope
                .split_whitespace()
                .filter(|s| allowed.contains(s))
                .collect::<Vec<_>>();
            if retained.is_empty() && !scope.trim().is_empty() {
                return Err(Error::InvalidClient(
                    "Authorization scope is no longer allowed".into(),
                ));
            }
            claims.scope = Some(retained.join(" "));
        }

        // 先签发并组装完整响应，确保失败时旧 Token 仍可重试。
        let tokens = token.renew_claims(&claims)?;
        let id_token = if claims
            .scope
            .as_deref()
            .is_some_and(|scope| scope.split_whitespace().any(|value| value == "openid"))
        {
            Some(token.issue_id_claims(req.client_id.clone(), &claims)?)
        } else {
            None
        };

        let response = TokenResponse {
            access_token: tokens.0,
            token_type: "Bearer".into(),
            expires_in: token.access_ttl(),
            refresh_token: Some(tokens.1),
            id_token,
            scope: claims.scope,
        };

        // 最后原子占用旧 Token，保证并发请求只有一个成功。
        let remaining = claims.exp.saturating_sub(crate::pkg::time::now()).max(1) as u64;
        let key = crate::token::refresh_key(refresh_token);
        if !kv
            .claim(&key, &Uuid::new_v4().to_string(), remaining)
            .await?
        {
            return Err(Error::TokenError("Refresh token already used".into()));
        }

        Ok(response)
    }
}
