use crate::pkg::totp::Config;
use serde::{Deserialize, Serialize};

/// 用户已绑定的 TOTP 信息。
#[derive(Clone, Serialize, Deserialize)]
pub struct TotpBinding {
    #[serde(skip_serializing)]
    pub secret: String,
    pub enabled: bool,
    /// 绑定时写入身份验证器的参数。服务端校验时使用同一份配置。
    pub config: Config,
}
