use crate::error::{Error, Result};
pub trait Secrets: Send + Sync {
    fn set(&self, key: &str, val: &str, ttl: u64) -> impl Future<Output = Result<()>> + Send;
    fn get(&self, key: &str) -> impl Future<Output = Result<Option<String>>> + Send;
    fn take(&self, key: &str) -> impl Future<Output = Result<Option<String>>> + Send;
    fn take_if(&self, key: &str, expected: &str) -> impl Future<Output = Result<bool>> + Send;
    fn del(&self, key: &str) -> impl Future<Output = Result<()>> + Send;

    /// 原子占用一个短期键。只有键不存在时返回 true，并写入值和过期时间。
    fn claim(
        &self,
        _key: &str,
        _val: &str,
        _ttl: u64,
    ) -> impl Future<Output = Result<bool>> + Send {
        std::future::ready(Err(Error::Unsupported(
            "Atomic claim is not supported".into(),
        )))
    }

    /// 原子递增短期失败计数。验证码校验依赖这个操作，存储不支持时应返回 `Unsupported`。
    fn incr(&self, _key: &str, _ttl: u64) -> impl Future<Output = Result<u32>> + Send {
        std::future::ready(Err(Error::Unsupported(
            "Atomic counter is not supported".into(),
        )))
    }
}
