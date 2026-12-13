use super::*;

pub(super) async fn run(
    options: &Options,
    secrets: &impl Secrets,
    node: &Node,
    context: &Context,
    action: Action,
) -> Result<Output> {
    let Kind::Issue(kind) = &node.kind else {
        return Err(Error::Unsupported(node.id.clone()));
    };
    if matches!(action, Action::IssueCaptcha) {
        let challenge = options
            .captcha_issue
            .issue(secrets, captcha_type(kind)?)
            .await?;
        return Ok(pass(json!({"challenge":challenge})));
    }
    let channel = channel(kind)?;
    let target = target(context, node, channel)?;
    let scene = node
        .args
        .get("scene")
        .and_then(Value::as_str)
        .filter(|scene| !scene.trim().is_empty())
        .unwrap_or(if channel == "email" {
            EmailCode::SCENE
        } else {
            SmsCode::SCENE
        });
    let key = Code::key(scene, &target);
    Code::issue(secrets, &key, options.code_ttl, options.code_digits).await?;
    Ok(pass(json!({
        "channel": channel,
        "target": target,
        "code_key": key,
        "scene": scene,
        "ttl": options.code_ttl,
    })))
}
