use super::*;

pub(super) async fn run(events: &impl Events, node: &Node, context: &Context) -> Result<Output> {
    let Kind::Effect(kind) = &node.kind else {
        return Err(Error::Unsupported(node.id.clone()));
    };
    let kind = kind.as_str();
    let event_type = match kind {
        "audit" => AuditEventType::AuthSuccess,
        "auth.failed" => AuditEventType::AuthFailed,
        "mfa.challenge" => AuditEventType::MfaChallenged,
        "mfa.passed" => AuditEventType::MfaPassed,
        "mfa.failed" => AuditEventType::MfaFailed,
        "passkey.success" => AuditEventType::PasskeyAuthSuccess,
        "passkey.failed" => AuditEventType::PasskeyAuthFailed,
        _ => {
            return Err(Error::Unsupported(format!(
                "Unsupported pipeline audit: {kind}"
            )));
        }
    };
    let denied = context.meta.get("pipeline.denied") == Some(&Value::Bool(true));
    let blocked = denied
        && context
            .data
            .values()
            .any(|data| data.get("decision").and_then(Value::as_str) == Some("Block"));
    let (event_type, outcome) = match event_type {
        _ if blocked => (AuditEventType::RiskBlocked, AuditOutcome::Denied),
        _ if denied => (AuditEventType::AuthFailed, AuditOutcome::Denied),
        AuditEventType::AuthFailed
        | AuditEventType::MfaFailed
        | AuditEventType::PasskeyAuthFailed => (event_type, AuditOutcome::Failure),
        _ => (event_type, AuditOutcome::Success),
    };
    let mut event = AuditEvent::new(
        event_type,
        event_string(context, "client_ip").unwrap_or_default(),
        outcome,
    )
    .with_metadata(json!({ "pipeline": true }));
    if let Some(identity) = context.identity.clone() {
        event = event.with_identity(identity);
    }
    events.record_event(&event).await?;
    Ok(pass(json!({ "recorded": true, "event_id": event.id })))
}
