use super::*;

pub(super) async fn verify(
    users: Option<&impl Users>,
    factors: &impl Factors,
    verifier: &verifier::Totp,
    context: &Context,
    data: &Value,
) -> Result<Output> {
    let code = string(data, "code")?;
    let timestamp = crate::pkg::time::now() as u64;
    // 前面的节点已经确认过身份时，只按这个身份读取绑定。
    if let Some(identity) = &context.identity {
        TotpCode::verify_with(factors, identity, &code, timestamp, verifier).await?;
        return Ok(confirmed(identity.clone()));
    }
    let account = string(data, "account")?;
    let users = users.ok_or_else(|| Error::Missing("Users".into()))?;
    let user =
        TotpCode::authenticate_with(users, factors, &account, &code, timestamp, verifier).await?;
    Ok(identity_pass(user))
}
