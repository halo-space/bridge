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
        let start = passkey.issue(
            subject,
            string(data, "name")?.as_str(),
            string(data, "display_name")?.as_str(),
        )?;
        return Ok(pass(json!({
            "mode": "register",
            "options": start.options,
            "state": start.state,
        })));
    }
    let subject = context
        .identity
        .as_ref()
        .ok_or(Error::UserNotFound)?
        .subject
        .clone();
    let passkeys = store
        .ok_or_else(|| Error::Missing("Passkeys".into()))?
        .list(&subject)
        .await?;
    let start = passkey.request(&passkeys)?;
    Ok(pass(json!({
        "mode": "request",
        "options": start.options,
        "state": start.state,
    })))
}
