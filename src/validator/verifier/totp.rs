use crate::error::{Error, Result};
use crate::pkg::totp::{self, Config};

/// 服务端的 TOTP 校验策略。窗口按绑定记录中的周期计算。
#[derive(Debug, Clone, Copy)]
pub struct Totp {
    window: u8,
}

impl Default for Totp {
    fn default() -> Self {
        Self {
            window: totp::Totp::DEFAULT_WINDOW,
        }
    }
}

impl Totp {
    /// 默认允许前后各一个周期。设为 0 时只接受当前周期，超过 10 时拒绝校验。
    pub fn window(mut self, window: u8) -> Self {
        self.window = window;
        self
    }

    pub(crate) fn valid(&self) -> bool {
        self.window <= 10
    }

    /// 时间来自服务端，算法、位数和周期来自绑定记录。
    pub fn check(&self, secret: &str, code: &str, timestamp: u64, config: Config) -> Result<bool> {
        if !self.valid() {
            return Err(Error::AuthFailed("Invalid TOTP window".into()));
        }
        totp::Totp::matches(secret, code, timestamp, config, self.window)
    }
}
