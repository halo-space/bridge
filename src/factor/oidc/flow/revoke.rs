use super::*;

impl Flow {
    /// 撤销 Token (RFC 7009 Token Revocation)
    pub async fn revoke_token<K: Secrets>(kv: &K, token: &str, ttl_secs: u64) -> Result<()> {
        if ttl_secs == 0 {
            return Err(Error::TokenError("Revocation TTL must be positive".into()));
        }
        let key = crate::token::revoke_key(token);
        kv.set(&key, "1", ttl_secs).await
    }
    /// 检查 Token 是否已被撤销
    pub async fn is_token_revoked<K: Secrets>(kv: &K, token: &str) -> Result<bool> {
        let key = crate::token::revoke_key(token);
        let val = kv.get(&key).await?;
        Ok(val.is_some())
    }
}
