use super::*;

pub(super) async fn run(
    options: &Options,
    secrets: &impl Secrets,
    data: &Value,
    action: Action,
) -> Result<Output> {
    let (channel, name) = match action {
        #[cfg(feature = "sms")]
        Action::Sms => (NotifyChannel::Sms, "sms"),
        #[cfg(feature = "mail")]
        Action::Mail => (NotifyChannel::Email, "email"),
        _ => return Err(Error::Unsupported("notification channel".into())),
    };
    let target = data
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Internal("Missing code target".into()))?;
    let key = data
        .get("code_key")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Internal("Missing code key".into()))?;
    let code = secrets
        .get(key)
        .await?
        .ok_or(Error::VerificationCodeExpired)?;
    let scene = data.get("scene").and_then(Value::as_str).unwrap_or("login");
    options
        .notify
        .send_code(channel, target, &code, scene, options.code_ttl)
        .await?;
    let simulated = options.notify.simulated(channel);
    Ok(pass(json!({
        "sent": options.notify.is_active(channel) && !simulated,
        "simulated": simulated,
        "channel": name,
        "target": target,
        "scene": scene,
    })))
}
