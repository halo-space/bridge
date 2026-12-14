#[cfg(feature = "passkey")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "passkey")]
use webauthn_rs::prelude::{Passkey as NativePasskey, PasskeyAuthentication, PasskeyRegistration};
#[cfg(feature = "passkey")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RegisterState {
    pub(crate) state: PasskeyRegistration,
    pub(crate) provider: String,
    pub(crate) subject: String,
    pub(crate) user_handle: String,
    pub(crate) display_name: String,
}

#[cfg(feature = "passkey")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AuthState {
    pub(crate) provider: String,
    pub(crate) subject: String,
    pub(crate) state: PasskeyAuthentication,
    pub(crate) passkeys: Vec<NativePasskey>,
}
#[cfg(feature = "passkey")]
use crate::error::{Error, Result};

/// Passkey 注册或认证状态的默认最大序列化大小。
pub(crate) const DEFAULT_STATE_LIMIT: usize = 256 * 1024;

#[cfg(feature = "passkey")]
pub(crate) fn state(value: String, limit: usize) -> Result<String> {
    if value.len() > limit {
        return Err(Error::WebAuthnError(
            "Passkey state exceeds the configured size limit".into(),
        ));
    }
    Ok(value)
}

#[cfg(feature = "passkey")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_limit_is_enforced() {
        assert!(state("ok".into(), 2).is_ok());
        assert!(state("too-long".into(), 2).is_err());
    }
}
