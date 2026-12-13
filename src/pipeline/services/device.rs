use super::*;

use crate::factor::enterprise::DeviceProof;

pub(super) async fn issue(
    devices: &impl Devices,
    secrets: &impl Secrets,
    data: &Value,
    ttl: u64,
) -> Result<Output> {
    let device_id = string(data, "device_id")?;
    let device = devices
        .find(&device_id)
        .await?
        .ok_or_else(|| Error::AuthFailed("Device not found".into()))?;
    let nonce = device.issue_nonce(secrets, ttl).await?;
    Ok(pass(json!({
        "device_id": device_id,
        "nonce": nonce,
        "expires_in": ttl,
    })))
}

pub(super) async fn verify(
    devices: &impl Devices,
    secrets: &impl Secrets,
    context: &Context,
    data: &Value,
) -> Result<Output> {
    let device_id = string(data, "device_id")?;
    let proof = DeviceProof {
        device_id: device_id.clone(),
        nonce: string(data, "nonce")?,
        at: data
            .get("at")
            .and_then(Value::as_i64)
            .ok_or_else(|| Error::AuthFailed("Missing field: at".into()))?,
        signature: string(data, "signature")?,
    };
    let now = crate::pkg::time::now();
    let window = 120;
    let device = devices
        .find(&device_id)
        .await?
        .ok_or(Error::InvalidCredentials)?;
    if let Some(identity) = &context.identity
        && identity.subject != device.subject
    {
        return Err(Error::InvalidCredentials);
    }
    // 仅在适配层将设备凭证拒绝转换成认证失败，存储错误仍向上返回。
    device
        .verify(&proof, now, window)
        .map_err(|error| match error {
            Error::AuthFailed(_) => Error::InvalidCredentials,
            other => other,
        })?;
    if secrets
        .take(&device.nonce_key(&proof.nonce))
        .await?
        .is_none()
    {
        return Err(Error::InvalidCredentials);
    }
    let subject = device.subject.clone();
    let mut used = device;
    used.last_used_at = Some(proof.at);
    if !devices.update(used).await? {
        return Err(Error::StoreError("Device update failed".into()));
    }
    let identity = context
        .identity
        .clone()
        .or_else(|| Some(crate::types::Identity::new("device", subject)));
    Ok(Output::Pass {
        routes: Vec::new(),
        data: json!({ "verified": true, "device_id": device_id }),
        identity,
        at: crate::pkg::time::now(),
    })
}
