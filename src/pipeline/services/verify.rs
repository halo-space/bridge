use super::*;

pub(super) async fn captcha(
    options: &Options,
    secrets: &impl Secrets,
    node: &Node,
    data: &Value,
) -> Result<Output> {
    let Kind::Verify(kind) = &node.kind else {
        return Err(Error::Unsupported(node.id.clone()));
    };
    let req: captcha::Answer =
        serde_json::from_value(data.clone()).map_err(|e| Error::CaptchaFailed(e.to_string()))?;
    if kind != "captcha" && captcha_type(kind)? != req.captcha_type {
        return Err(Error::CaptchaFailed("Captcha type mismatch".into()));
    }
    options.captcha_verify.verify(secrets, &req).await?;
    let token = options
        .captcha_issue
        .token(secrets, &req.id, options.captcha_ttl)
        .await?;
    Ok(pass(json!({ "token": token })))
}

pub(super) async fn code(
    users: &impl Users,
    secrets: &impl Secrets,
    node: &Node,
    data: &Value,
) -> Result<Output> {
    let Kind::Verify(kind) = &node.kind else {
        return Err(Error::Unsupported(node.id.clone()));
    };
    let code = string(data, "code")?;
    let scene = data.get("scene").and_then(Value::as_str);
    let user = match kind.as_str() {
        "sms" => {
            SmsCode::authenticate_scene(
                users,
                secrets,
                &string(data, "phone")?,
                &code,
                scene.unwrap_or(SmsCode::SCENE),
            )
            .await?
        }
        "email" => {
            EmailCode::authenticate_scene(
                users,
                secrets,
                &string(data, "email")?,
                &code,
                scene.unwrap_or(EmailCode::SCENE),
            )
            .await?
        }
        _ => return Err(Error::Unsupported(node.id.clone())),
    };
    Ok(identity_pass(user))
}
