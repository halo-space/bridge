use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::store::{Limits, Rule, Secrets};

#[derive(Debug, Clone, Copy)]
pub enum Scene {
    Login,
    Register,
    Email,
    Phone,
    Reset,
    Bind,
}

impl Scene {
    pub const SMS: &'static str = "login_sms";
    pub const EMAIL: &'static str = "login_email";

    // Login 只接收短信或邮箱目标。其他业务场景沿用调用方指定的名称。
    fn for_target(self, target: &str) -> &'static str {
        match self {
            Self::Login if target.contains('@') => Self::EMAIL,
            Self::Login => Self::SMS,
            _ => self.name(),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Register => "register",
            Self::Email => "verify_email",
            Self::Phone => "verify_phone",
            Self::Reset => "reset_password",
            Self::Bind => "bind_factor",
        }
    }
}

/// 一次性验证码签发。
pub struct Code;

impl Code {
    pub fn key(scene: &str, target: &str) -> String {
        format!("code:{scene}:{}", Self::target(target))
    }

    pub fn scene_key(scene: Scene, target: &str) -> String {
        Self::key(scene.for_target(target), target)
    }

    pub fn code(digits: usize) -> String {
        let digits = digits.clamp(4, 12);
        let mut bytes = [0u8; 8];
        OsRng.fill_bytes(&mut bytes);
        let value = u64::from_be_bytes(bytes) % 10u64.pow(digits as u32);
        format!("{value:0width$}", width = digits)
    }

    pub async fn issue<K: Secrets>(kv: &K, key: &str, ttl: u64, digits: usize) -> Result<String> {
        if ttl == 0 {
            return Err(crate::error::Error::AuthFailed(
                "Verification code TTL must be positive".into(),
            ));
        }
        let code = Self::code(digits);
        kv.set(key, &code, ttl).await?;
        Ok(code)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn issue_with_rate<K: Secrets, R: Limits>(
        kv: &K,
        rate: &R,
        key: &str,
        rate_key: &str,
        ttl: u64,
        digits: usize,
        limit: u32,
        window_secs: u64,
    ) -> Result<String> {
        rate.allow(rate_key, Rule::new(limit, window_secs))
            .await?
            .enforce()?;
        Self::issue(kv, key, ttl, digits).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn issue_scene_with_rate<K: Secrets, R: Limits>(
        kv: &K,
        rate: &R,
        scene: Scene,
        target: &str,
        ttl: u64,
        digits: usize,
        limit: u32,
        window_secs: u64,
    ) -> Result<String> {
        let key = Self::scene_key(scene, target);
        let rate_key = format!("{}:{}", scene.for_target(target), Self::target(target));
        Self::issue_with_rate(kv, rate, &key, &rate_key, ttl, digits, limit, window_secs).await
    }

    fn target(target: &str) -> String {
        let digest = Sha256::digest(target.as_bytes());
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
