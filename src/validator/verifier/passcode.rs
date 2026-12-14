use super::same;
use crate::error::{Error, Result};
use crate::store::Secrets;

/// 一次性验证码校验。
pub struct Passcode;

impl Passcode {
    pub fn check(expected: &str, actual: &str) -> bool {
        same(expected.trim(), actual.trim())
    }

    pub async fn take<K: Secrets>(kv: &K, key: &str, actual: &str) -> Result<()> {
        Self::take_with(kv, key, actual, async { Ok(()) }).await
    }

    // 只在答案正确后查询依赖。读取失败时保留原有效期，查询成功后仍需原子消费。
    pub(crate) async fn take_with<K: Secrets, T>(
        kv: &K,
        key: &str,
        actual: &str,
        lookup: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let expected = kv.get(key).await?.ok_or(Error::InvalidVerificationCode)?;
        if !Self::check(&expected, actual) {
            return Err(Error::InvalidVerificationCode);
        }
        let result = lookup.await?;
        if kv.take_if(key, &expected).await? {
            Ok(result)
        } else {
            Err(Error::InvalidVerificationCode)
        }
    }
}
