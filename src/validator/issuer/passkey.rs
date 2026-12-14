use crate::error::Result;
use crate::factor::passkey::Passkey as StoredPasskey;
use crate::validator::passkey::{AuthState, RegisterState};
use crate::validator::passkey::{DEFAULT_STATE_LIMIT, state as limit_state};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey as NativePasskey, Webauthn, WebauthnBuilder};

/// Passkey 注册和认证选项签发器。
pub struct Passkey {
    webauthn: Webauthn,
    state_limit: usize,
}

impl Passkey {
    pub fn new(rp_id: &str, origin: &str, name: &str) -> Result<Self> {
        let origin =
            Url::parse(origin).map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        let mut builder = WebauthnBuilder::new(rp_id, &origin)
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        builder = builder.rp_name(name);
        let webauthn = builder
            .build()
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        Ok(Self {
            webauthn,
            state_limit: DEFAULT_STATE_LIMIT,
        })
    }

    /// 设置注册和认证状态的最大序列化大小。
    pub fn limit(mut self, limit: usize) -> Result<Self> {
        if limit == 0 {
            return Err(crate::error::Error::WebAuthnError(
                "Passkey state limit must be greater than zero".into(),
            ));
        }
        self.state_limit = limit;
        Ok(self)
    }

    /// 为新凭证签发注册选项和结构化状态。
    pub fn issue(
        &self,
        identity: &crate::types::Identity,
        name: &str,
        display_name: &str,
    ) -> Result<Start> {
        if identity.subject.trim().is_empty() || identity.provider.trim().is_empty() {
            return Err(crate::error::Error::WebAuthnError(
                "Passkey provider and subject are required".into(),
            ));
        }
        let user_handle = Uuid::new_v4();
        let (options, state) = self
            .webauthn
            .start_passkey_registration(user_handle, name, display_name, None)
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        let state = RegisterState {
            state,
            provider: identity.provider.clone(),
            subject: identity.subject.clone(),
            user_handle: user_handle.to_string(),
            display_name: display_name.to_string(),
        };
        Ok(Start {
            options: serde_json::to_value(options)
                .map_err(|e| crate::error::Error::Internal(e.to_string()))?,
            state: limit_state(
                serde_json::to_string(&state)
                    .map_err(|e| crate::error::Error::Internal(e.to_string()))?,
                self.state_limit,
            )?,
        })
    }

    /// 为已登记凭证签发认证请求选项和结构化状态。
    pub fn request(&self, passkeys: &[StoredPasskey]) -> Result<Start> {
        let owner = passkeys
            .first()
            .ok_or_else(|| crate::error::Error::WebAuthnError("No registered passkeys".into()))?;
        if owner.provider.trim().is_empty()
            || owner.subject.trim().is_empty()
            || passkeys
                .iter()
                .any(|key| key.provider != owner.provider || key.subject != owner.subject)
        {
            return Err(crate::error::Error::WebAuthnError(
                "Passkey identity mismatch".into(),
            ));
        }
        let passkeys: Vec<NativePasskey> = passkeys
            .iter()
            .map(|passkey| {
                let data = passkey.data.as_deref().ok_or_else(|| {
                    crate::error::Error::WebAuthnError("Missing Passkey data".into())
                })?;
                serde_json::from_str(data)
                    .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))
            })
            .collect::<Result<Vec<_>>>()?;
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        Ok(Start {
            options: serde_json::to_value(options)
                .map_err(|e| crate::error::Error::Internal(e.to_string()))?,
            state: limit_state(
                serde_json::to_string(&AuthState {
                    provider: owner.provider.clone(),
                    subject: owner.subject.clone(),
                    state,
                    passkeys,
                })
                .map_err(|e| crate::error::Error::Internal(e.to_string()))?,
                self.state_limit,
            )?,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Start {
    pub options: serde_json::Value,
    pub state: String,
}
