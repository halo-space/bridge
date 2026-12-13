use crate::error::Result;
use crate::pkg::totp::{self, Config};

/// TOTP Secret 签发。
pub struct Totp;

impl Totp {
    pub fn secret() -> String {
        totp::Totp::generate_secret()
    }

    /// 使用将要保存到绑定记录的同一份参数生成绑定链接。
    pub fn uri(issuer: &str, account: &str, secret: &str, config: Config) -> Result<String> {
        totp::Totp::generate_otpauth_uri(issuer, account, secret, config)
    }

    pub fn qr(secret_uri: &str) -> Result<String> {
        totp::Totp::generate_qr_data_uri(secret_uri)
    }
}
