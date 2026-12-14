use crate::error::Result;
use crate::types::{Identity, Passkey};
pub trait Passkeys: Send + Sync {
    fn save(&self, passkey: Passkey) -> impl Future<Output = Result<()>> + Send;
    fn find(&self, credential_id: &str) -> impl Future<Output = Result<Option<Passkey>>> + Send;
    fn list(&self, identity: &Identity) -> impl Future<Output = Result<Vec<Passkey>>> + Send;
    /// 使用旧计数器做 CAS，并原子保存完整凭证状态。
    fn update(
        &self,
        credential_id: &str,
        old_count: u32,
        passkey: Passkey,
    ) -> impl Future<Output = Result<bool>> + Send;
}
