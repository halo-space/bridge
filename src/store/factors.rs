use crate::error::Result;
use crate::types::{Identity, TotpBinding};
pub trait Factors: Send + Sync {
    /// 按身份读取密钥、启用状态和扫码时保存的参数。应用负责密钥解密。
    fn find_totp(
        &self,
        identity: &Identity,
    ) -> impl Future<Output = Result<Option<TotpBinding>>> + Send;
}
