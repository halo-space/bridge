use super::*;

pub(super) async fn run(
    passkey: &PasskeyIssue,
    store: Option<&impl Passkeys>,
    data: &Value,
    context: &Context,
) -> Result<Output> {
    if data.get("name").is_some() && data.get("display_name").is_some() {
        let subject = data
            .get("subject")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::AuthFailed("Missing field: subject".into()))?;
        let identity = context
            .identity
            .as_ref()
            .ok_or_else(|| Error::Missing("Passkey registration requires an identity".into()))?;
        if identity.subject != subject {
            return Err(Error::InvalidCredentials);
        }
        let start = passkey.issue(
            identity,
            string(data, "name")?.as_str(),
            string(data, "display_name")?.as_str(),
        )?;
        return Ok(pass(json!({
            "mode": "register",
            "options": start.options,
            "state": start.state,
        })));
    }
    let identity = context.identity.as_ref().ok_or(Error::UserNotFound)?;
    let passkeys = store
        .ok_or_else(|| Error::Missing("Passkeys".into()))?
        .list(identity)
        .await?;
    if passkeys
        .iter()
        .any(|key| key.provider != identity.provider || key.subject != identity.subject)
    {
        return Err(Error::InvalidCredentials);
    }
    let start = passkey.request(&passkeys)?;
    Ok(pass(json!({
        "mode": "request",
        "options": start.options,
        "state": start.state,
    })))
}
