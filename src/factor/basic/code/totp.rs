use crate::error::{Error, Result};
use crate::store::{Factors, Users};
use crate::types::{AuthResult, Identity, Method, User};
use crate::validator::verifier;

/// 账号 + TOTP 登录。
pub struct Totp;

impl Totp {
    pub async fn result<U: Users, T: Factors>(
        user_store: &U,
        totp_store: &T,
        account: &str,
        code: &str,
        timestamp: u64,
    ) -> Result<AuthResult> {
        let user = Self::authenticate(user_store, totp_store, account, code, timestamp).await?;
        Ok(AuthResult::new(user.identity(), Method::Totp))
    }

    pub async fn authenticate<U: Users, T: Factors>(
        user_store: &U,
        totp_store: &T,
        account: &str,
        code: &str,
        timestamp: u64,
    ) -> Result<User> {
        Self::authenticate_with(
            user_store,
            totp_store,
            account,
            code,
            timestamp,
            &verifier::Totp::default(),
        )
        .await
    }

    /// 账号直接登录时，先从调用方取得用户身份，再读取该身份的绑定。
    pub async fn authenticate_with<U: Users, T: Factors>(
        user_store: &U,
        totp_store: &T,
        account: &str,
        code: &str,
        timestamp: u64,
        verifier: &verifier::Totp,
    ) -> Result<User> {
        let user = user_store
            .find_by_username(account)
            .await?
            .ok_or(Error::InvalidCredentials)?;
        if !user.is_active {
            return Err(Error::UserDisabled);
        }

        Self::verify_with(totp_store, &user.identity(), code, timestamp, verifier).await?;
        Ok(user)
    }

    /// 已有身份时只读取该主体的绑定，无需再次查询用户名。
    pub async fn verify<T: Factors>(
        totp_store: &T,
        identity: &Identity,
        code: &str,
        timestamp: u64,
    ) -> Result<()> {
        Self::verify_with(
            totp_store,
            identity,
            code,
            timestamp,
            &verifier::Totp::default(),
        )
        .await
    }

    /// 两种登录路径在这里使用相同的绑定参数和服务端时间容差。
    pub async fn verify_with<T: Factors>(
        totp_store: &T,
        identity: &Identity,
        code: &str,
        timestamp: u64,
        verifier: &verifier::Totp,
    ) -> Result<()> {
        let binding = totp_store
            .find_totp(identity)
            .await?
            .ok_or(Error::InvalidCredentials)?;
        if !binding.enabled || !verifier.check(&binding.secret, code, timestamp, binding.config)? {
            return Err(Error::InvalidCredentials);
        }

        Ok(())
    }
}
