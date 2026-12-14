use super::{Context, Kind, Node, Output, Reason, Runner};
use crate::audit::{AuditEvent, AuditEventType, AuditOutcome};
use crate::error::{Error, Result};
use crate::factor::basic::code::{Email as EmailCode, Sms as SmsCode, Totp as TotpCode};
use crate::factor::basic::password::{Account, Email as EmailPassword, Phone as PhonePassword};
use crate::risk::RiskEngine;
use crate::store::{Devices, Events, Factors, Limits, Noop, Passkeys, Rule, Secrets, Users};
use crate::types::User;
use crate::validator::captcha;
use crate::validator::issuer::{Captcha as CaptchaIssue, Code};
#[cfg(any(feature = "mail", feature = "sms"))]
use crate::validator::sender::{Notify, NotifyChannel};
use crate::validator::verifier::{self, Captcha as CaptchaVerify};
#[cfg(feature = "passkey")]
use crate::validator::{issuer::Passkey as PasskeyIssue, verifier::Passkey as PasskeyVerify};
use serde_json::{Value, json};

mod audit;
mod bindings;
mod check;
mod contract;
#[cfg(feature = "enterprise")]
mod device;
mod issue;
mod limits;
mod options;
#[cfg(feature = "passkey")]
mod passkey_issue;
#[cfg(feature = "passkey")]
mod passkey_verify;
mod password;
mod registry;
mod requirements;
#[cfg(any(feature = "mail", feature = "sms"))]
mod send;
mod totp;
mod verify;

use bindings::Absent;
use options::Options;
use registry::Action;

/// 默认执行器。只注入流程实际使用的存储、算法和发送通道。
/// 例如仅用密码登录时，调用 `Services::new().users(users)` 即可。
pub struct Services<
    S = Absent,
    U = Absent,
    F = Absent,
    P = Absent,
    E = Absent,
    D = Absent,
    L = Noop,
> {
    pub secrets: Option<S>,
    pub users: Option<U>,
    pub factors: Option<F>,
    pub passkeys: Option<P>,
    pub events: Option<E>,
    pub devices: Option<D>,
    pub limits: Option<L>,
    options: Options,
}

fn required<'a, T>(value: &'a Option<T>, name: &str) -> Result<&'a T> {
    value
        .as_ref()
        .ok_or_else(|| Error::Missing(name.to_string()))
}

impl<S, U, F, P, E, D, L> Runner for Services<S, U, F, P, E, D, L>
where
    S: Secrets,
    U: Users,
    F: Factors,
    P: Passkeys,
    E: Events,
    D: Devices,
    L: Limits,
{
    fn supports(&self, node: &Node) -> bool {
        self.validate(node).is_ok()
    }

    fn validate(&self, node: &Node) -> Result<()> {
        if matches!(node.kind, Kind::Input) {
            return Ok(());
        }
        self.resolve(node, None).map(|_| ())
    }

    fn validate_start(&self, node: &Node, context: &Context) -> Result<()> {
        self.validate(node)?;
        if matches!(&node.kind,Kind::Issue(code) if code=="passkey") && context.identity.is_none() {
            return Err(Error::Missing(format!(
                "{}: Passkey requires an existing identity",
                node.id
            )));
        }
        if matches!(&node.kind, Kind::Verify(kind) if kind == "totp") && context.identity.is_none()
        {
            if !node.input.is_empty()
                && !node
                    .input
                    .get("account")
                    .is_some_and(|field| field.required)
            {
                return Err(Error::Missing(format!(
                    "{}: TOTP login requires account and Users, or an existing identity",
                    node.id
                )));
            }
            required(&self.users, "Users")?;
        }
        Ok(())
    }

    async fn run(&self, node: &Node, context: &Context) -> Result<Output> {
        let (action, rule) = self.resolve(node, Some(context))?;
        let guard = match limits::allow(self.limits.as_ref(), rule, node, context).await {
            Ok(guard) => guard,
            Err(error) => return failure(&node.kind, error),
        };
        let data = || node_data(context, node);
        let secrets = || required(&self.secrets, "Secrets");
        let users = || required(&self.users, "Users");
        let result = match action {
            Action::Check | Action::Risk => self.options.check(node, context).await,
            Action::Audit => audit::run(required(&self.events, "Events")?, node, context).await,
            Action::IssueCode | Action::IssueCaptcha => {
                issue::run(&self.options, secrets()?, node, context, action).await
            }
            #[cfg(feature = "enterprise")]
            Action::IssueDevice => {
                device::issue(
                    required(&self.devices, "Devices")?,
                    secrets()?,
                    context,
                    data()?,
                    self.options.device_ttl,
                )
                .await
            }
            #[cfg(feature = "passkey")]
            Action::IssuePasskey => {
                passkey_issue::run(
                    required(&self.options.passkey_issue, "issuer::Passkey")?,
                    self.passkeys.as_ref(),
                    context.data.get(&node.id).unwrap_or(&Value::Null),
                    context,
                )
                .await
            }
            #[cfg(any(feature = "sms", feature = "mail"))]
            Action::Sms | Action::Mail => {
                send::run(&self.options, secrets()?, data()?, action).await
            }
            Action::Password => {
                password::verify(users()?, &self.options.codecs, node, data()?).await
            }
            Action::Totp => {
                totp::verify(
                    self.users.as_ref(),
                    required(&self.factors, "Factors")?,
                    &self.options.totp,
                    context,
                    data()?,
                )
                .await
            }
            Action::VerifyCode => verify::code(users()?, secrets()?, node, data()?).await,
            Action::VerifyCaptcha => {
                verify::captcha(&self.options, secrets()?, node, data()?).await
            }
            #[cfg(feature = "enterprise")]
            Action::VerifyDevice => {
                device::verify(
                    required(&self.devices, "Devices")?,
                    secrets()?,
                    context,
                    data()?,
                )
                .await
            }
            #[cfg(feature = "passkey")]
            Action::VerifyPasskey => {
                passkey_verify::run(
                    required(&self.options.passkey_verify, "verifier::Passkey")?,
                    required(&self.passkeys, "Passkeys")?,
                    secrets()?,
                    context,
                    data()?,
                )
                .await
            }
            #[cfg(not(feature = "passkey"))]
            Action::IssuePasskey | Action::VerifyPasskey => {
                Err(Error::Unsupported("feature passkey".into()))
            }
            #[cfg(not(feature = "enterprise"))]
            Action::IssueDevice | Action::VerifyDevice => {
                Err(Error::Unsupported("feature enterprise".into()))
            }
            #[cfg(not(any(feature = "sms", feature = "mail")))]
            Action::Sms | Action::Mail => Err(Error::Unsupported("feature sms or mail".into())),
        };
        let result = match guard {
            Some(guard) if matches!(node.kind, Kind::Verify(_)) => guard.finish(result).await,
            _ => result,
        };
        match result {
            Ok(output) => Ok(output),
            Err(error) => failure(&node.kind, error),
        }
    }
}

// 只有凭证校验失败才参与连续失败计数。保留基础因子的 Result 接口。
fn rejection(error: &Error) -> Option<Reason> {
    match error {
        Error::InvalidCredentials
        | Error::UserNotFound
        | Error::WebAuthnError(_)
        | Error::MagicLinkError(_) => Some(Reason::InvalidCredentials),
        Error::InvalidVerificationCode | Error::CaptchaFailed(_) => Some(Reason::InvalidCode),
        Error::VerificationCodeExpired | Error::CaptchaExpired => Some(Reason::ExpiredCode),
        _ => None,
    }
}

fn failure(kind: &Kind, error: Error) -> Result<Output> {
    let (reason, retry) = match error {
        Error::Limited { retry_after } => (Reason::Limited { retry_after }, true),
        Error::Locked { retry_after } => (Reason::Locked { retry_after }, false),
        Error::UserDisabled | Error::RiskBlocked(_) => (Reason::Blocked, false),
        error => {
            let Some(mut reason) = rejection(&error) else {
                return Err(error);
            };
            if reason == Reason::InvalidCredentials
                && matches!(kind, Kind::Verify(code) if code == "totp")
            {
                reason = Reason::InvalidCode;
            }
            (reason, true)
        }
    };
    Ok(Output::Fail { reason, retry })
}

fn pass(data: Value) -> Output {
    Output::Pass {
        routes: Vec::new(),
        data,
        identity: None,
        at: crate::pkg::time::now(),
    }
}

fn identity_pass(user: User) -> Output {
    confirmed(user.identity())
}

fn confirmed(identity: crate::types::Identity) -> Output {
    let subject = &identity.subject;
    Output::Pass {
        routes: Vec::new(),
        data: json!({ "authenticated": true, "subject": subject }),
        identity: Some(identity),
        at: crate::pkg::time::now(),
    }
}

fn channel(kind: &str) -> Result<&'static str> {
    if kind == "sms" {
        Ok("sms")
    } else if kind == "email" {
        Ok("email")
    } else {
        Err(Error::Unsupported(format!(
            "Unsupported pipeline issuer: {kind}"
        )))
    }
}

fn captcha_type(kind: &str) -> Result<captcha::Kind> {
    match kind.rsplit('.').next().unwrap_or(kind) {
        "image" => Ok(captcha::Kind::Image),
        "slider" => Ok(captcha::Kind::Slider),
        "rotate" => Ok(captcha::Kind::Rotate),
        "click" => Ok(captcha::Kind::Click),
        _ => Err(Error::Unsupported(format!(
            "Unsupported pipeline captcha: {kind}"
        ))),
    }
}

fn node_data<'a>(context: &'a Context, node: &Node) -> Result<&'a Value> {
    context
        .data
        .get(&node.id)
        .ok_or_else(|| Error::AuthFailed(format!("Missing input for node: {}", node.id)))
}

fn string(value: &Value, key: &str) -> Result<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| Error::AuthFailed(format!("Missing field: {key}")))
}

fn event_string(context: &Context, key: &str) -> Option<String> {
    context
        .data
        .values()
        .find_map(|value| value.get(key).and_then(Value::as_str).map(str::to_string))
}

fn target(context: &Context, node: &Node, channel: &str) -> Result<String> {
    let key = if channel == "email" { "email" } else { "phone" };
    if let Some(value) = context.data.get(&node.id)
        && let Some(target) = value.get(key).and_then(Value::as_str)
    {
        return Ok(target.to_string());
    }
    Err(Error::AuthFailed(format!("Missing field: {key}")))
}
