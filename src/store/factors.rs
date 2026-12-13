use crate::error::Result;
use crate::types::{Identity, TotpBinding};
#[allow(async_fn_in_trait)]
pub trait Factors: Send + Sync {
    /// 按身份读取密钥、启用状态和扫码时保存的参数。应用负责密钥解密。
    async fn find_totp(&self, identity: &Identity) -> Result<Option<TotpBinding>>;
}
