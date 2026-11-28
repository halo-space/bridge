use crate::error::Result;
use crate::factor::passkey::Passkey as StoredPasskey;
use crate::store::Secrets;
use crate::validator::passkey::{DEFAULT_STATE_LIMIT, state as limit_state};
use base64::Engine;
use serde::{Deserialize, Serialize};
use url::Url;
use webauthn_rs::prelude::{
    Passkey as NativePasskey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};

/// Passkey 注册结果和认证结果校验器。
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

    /// 校验注册结果并转换为调用方可保存的凭证模型。
    pub fn register(&self, input: &str, state: &str) -> Result<StoredPasskey> {
        let state = limit_state(state.to_string(), self.state_limit)?;
        let input: RegisterPublicKeyCredential = serde_json::from_str(input)
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        let state: RegisterState = serde_json::from_str(&state)
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        let RegisterState {
            state,
            subject,
            user_handle,
            display_name,
        } = state;
        let passkey = self
            .webauthn
            .finish_passkey_registration(&input, &state)
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        let data = serde_json::to_string(&passkey)
            .map_err(|e| crate::error::Error::Internal(e.to_string()))?;
        let info: NativeInfo = serde_json::from_str(&data)
            .map_err(|e| crate::error::Error::Internal(e.to_string()))?;
        let public_key = serde_json::to_string(passkey.get_public_key())
            .map_err(|e| crate::error::Error::Internal(e.to_string()))?;
        Ok(StoredPasskey {
            subject,
            credential_id: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(passkey.cred_id()),
            public_key,
            sign_count: 0,
            transports: Vec::new(),
            aaguid: None,
            user_handle: Some(user_handle),
            display_name: Some(display_name),
            created_at: crate::pkg::time::now(),
            last_used_at: None,
            passwordless: false,
            user_verified: info.cred.user_verified,
            backup_eligible: info.cred.backup_eligible,
            backup_state: info.cred.backup_state,
            data: Some(data),
        })
    }

    /// 使用调用方保存的注册状态完成校验，并在成功后原子消费状态。
    pub async fn register_once<K: Secrets>(
        &self,
        kv: &K,
        key: &str,
        input: &str,
        state: &str,
    ) -> Result<StoredPasskey> {
        let stored = kv.get(key).await?.ok_or_else(|| {
            crate::error::Error::WebAuthnError("Passkey registration state expired".into())
        })?;
        if stored != state {
            return Err(crate::error::Error::WebAuthnError(
                "Passkey registration state mismatch".into(),
            ));
        }
        let passkey = self.register(input, &stored)?;
        if !kv.take_if(key, &stored).await? {
            return Err(crate::error::Error::WebAuthnError(
                "Passkey registration state already used".into(),
            ));
        }
        Ok(passkey)
    }

    /// 校验认证结果并返回计数器和最新凭证状态。
    pub fn verify(&self, input: &str, state: &str) -> Result<Auth> {
        let state = limit_state(state.to_string(), self.state_limit)?;
        let input: PublicKeyCredential = serde_json::from_str(input)
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        let state: AuthState = serde_json::from_str(&state)
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        let AuthState { state, passkeys } = state;
        let result = self
            .webauthn
            .finish_passkey_authentication(&input, &state)
            .map_err(|e| crate::error::Error::WebAuthnError(e.to_string()))?;
        let mut matched = passkeys
            .into_iter()
            .find(|passkey| passkey.cred_id() == result.cred_id())
            .ok_or_else(|| {
                crate::error::Error::WebAuthnError("Passkey credential is not registered".into())
            })?;
        matched.update_credential(&result);
        let data = Some(
            serde_json::to_string(&matched)
                .map_err(|e| crate::error::Error::Internal(e.to_string()))?,
        );
        Ok(Auth {
            credential_id: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(result.cred_id()),
            counter: result.counter(),
            at: crate::pkg::time::now(),
            user_verified: result.user_verified(),
            backup_eligible: result.backup_eligible(),
            backup_state: result.backup_state(),
            needs_update: result.needs_update(),
            data,
        })
    }

    /// 使用调用方保存的认证状态完成校验，并在成功后原子消费状态。
    pub async fn verify_once<K: Secrets>(
        &self,
        kv: &K,
        key: &str,
        input: &str,
        state: &str,
    ) -> Result<Auth> {
        let stored = kv.get(key).await?.ok_or_else(|| {
            crate::error::Error::WebAuthnError("Passkey authentication state expired".into())
        })?;
        if stored != state {
            return Err(crate::error::Error::WebAuthnError(
                "Passkey authentication state mismatch".into(),
            ));
        }
        let auth = self.verify(input, &stored)?;
        if !kv.take_if(key, &stored).await? {
            return Err(crate::error::Error::WebAuthnError(
                "Passkey authentication state already used".into(),
            ));
        }
        Ok(auth)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegisterState {
    state: PasskeyRegistration,
    subject: String,
    user_handle: String,
    display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthState {
    state: PasskeyAuthentication,
    passkeys: Vec<NativePasskey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Auth {
    pub credential_id: String,
    pub counter: u32,
    pub at: i64,
    pub user_verified: bool,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub needs_update: bool,
    pub data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NativeInfo {
    #[serde(default)]
    cred: CredentialInfo,
}

#[derive(Debug, Default, Deserialize)]
struct CredentialInfo {
    #[serde(default)]
    user_verified: bool,
    #[serde(default)]
    backup_eligible: bool,
    #[serde(default)]
    backup_state: bool,
}
