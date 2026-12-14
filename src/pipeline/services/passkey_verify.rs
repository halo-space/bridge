use super::*;

pub(super) async fn run(
    passkey: &PasskeyVerify,
    passkeys: &impl Passkeys,
    secrets: &impl Secrets,
    context: &Context,
    data: &Value,
) -> Result<Output> {
    let input = string(data, "input").or_else(|_| string(data, "credential"))?;
    let state = string(data, "state")?;
    let state_key = string(data, "state_key")?;
    let auth = passkey
        .verify_once(secrets, &state_key, &input, &state)
        .await?;
    let stored = passkeys
        .find(&auth.credential_id)
        .await?
        .ok_or_else(|| Error::WebAuthnError("Passkey is not registered".into()))?;
    if stored.provider != auth.provider
        || stored.subject != auth.subject
        || stored.subject.trim().is_empty()
        || stored.provider.trim().is_empty()
    {
        return Err(Error::WebAuthnError(
            "Passkey ownership is inconsistent".into(),
        ));
    }
    if let Some(identity) = &context.identity
        && (identity.provider != stored.provider || identity.subject != stored.subject)
    {
        return Err(Error::WebAuthnError("Passkey identity mismatch".into()));
    }
    if !stored.can_update(auth.counter) {
        return Err(Error::WebAuthnError(
            "Passkey counter did not advance".into(),
        ));
    }
    let mut updated = stored.clone();
    updated.sign_count = auth.counter;
    updated.last_used_at = Some(auth.at);
    updated.user_verified = auth.user_verified;
    updated.backup_eligible = auth.backup_eligible;
    updated.backup_state = auth.backup_state;
    if let Some(data) = auth.data {
        updated.data = Some(data);
    }
    if !passkeys
        .update(&auth.credential_id, stored.sign_count, updated)
        .await?
    {
        return Err(Error::Transient("Passkey counter update lost race".into()));
    }
    let identity = context
        .identity
        .clone()
        .or_else(|| Some(crate::types::Identity::new(stored.provider, stored.subject)));
    Ok(Output::Pass {
        routes: Vec::new(),
        data: json!({
        "verified": true,
        "credential_id": auth.credential_id,
        "counter": auth.counter,
        "user_verified": auth.user_verified,
        }),
        identity,
        at: crate::pkg::time::now(),
    })
}
