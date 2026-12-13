use super::*;

impl<S, U, F, P, E, D, L: Limits> Services<S, U, F, P, E, D, L> {
    /// 发布时核对声明的输入，执行时根据实际身份和输入补充动态依赖。
    pub(super) fn resolve(
        &self,
        node: &Node,
        context: Option<&Context>,
    ) -> Result<(Action, Option<Rule>)> {
        let action = registry::lookup(&node.kind)
            .filter(|h| contract::supports(node, *h))
            .ok_or_else(|| Error::Unsupported(format!("{} {:?}", node.id, node.kind)))?;
        let mut missing = Vec::new();
        let mut need = |ready: bool, name: &'static str| {
            if !ready {
                missing.push(name);
            }
        };
        let rule = limits::rule(node)?;
        if rule.is_some() {
            if matches!(action, Action::Check | Action::Risk | Action::Audit) {
                return Err(Error::Unsupported(format!(
                    "{} does not support limit rules",
                    node.id
                )));
            }
            need(self.limits.as_ref().is_some_and(Limits::enabled), "Limits");
        }
        match action {
            Action::Check => (),
            Action::Risk => need(self.options.risk.is_some(), "RiskEngine"),
            Action::Audit => need(self.events.is_some(), "Events"),
            Action::Password => need(self.users.is_some(), "Users"),
            Action::Totp => {
                need(self.factors.is_some(), "Factors");
                let login = context.map_or_else(
                    || node.input.get("account").is_some_and(|f| f.required),
                    |ctx| ctx.identity.is_none(),
                );
                if login {
                    need(self.users.is_some(), "Users");
                }
                if !self.options.totp.valid() {
                    return Err(Error::Unsupported(format!(
                        "{}: invalid TOTP window",
                        node.id
                    )));
                }
            }
            Action::IssueCode | Action::IssueCaptcha | Action::VerifyCaptcha => {
                need(self.secrets.is_some(), "Secrets")
            }
            Action::VerifyCode => {
                need(self.users.is_some(), "Users");
                need(self.secrets.is_some(), "Secrets");
            }
            Action::IssueDevice | Action::VerifyDevice => {
                need(cfg!(feature = "enterprise"), "feature enterprise");
                need(self.devices.is_some(), "Devices");
                need(self.secrets.is_some(), "Secrets");
            }
            Action::IssuePasskey => {
                #[cfg(feature = "passkey")]
                need(self.options.passkey_issue.is_some(), "issuer::Passkey");
                #[cfg(not(feature = "passkey"))]
                need(false, "issuer::Passkey (feature passkey)");
                let register = context.map_or_else(
                    || node.input.contains_key("name") && node.input.contains_key("display_name"),
                    |ctx| {
                        ctx.data.get(&node.id).is_some_and(|data| {
                            data.get("name").is_some() && data.get("display_name").is_some()
                        })
                    },
                );
                if !register {
                    need(self.passkeys.is_some(), "Passkeys");
                }
            }
            Action::VerifyPasskey => {
                #[cfg(feature = "passkey")]
                need(self.options.passkey_verify.is_some(), "verifier::Passkey");
                #[cfg(not(feature = "passkey"))]
                need(false, "verifier::Passkey (feature passkey)");
                need(self.passkeys.is_some(), "Passkeys");
                need(self.secrets.is_some(), "Secrets");
            }
            Action::Sms => {
                need(self.secrets.is_some(), "Secrets");
                #[cfg(feature = "sms")]
                match self.options.notify.sms() {
                    None => need(false, "SmsSender"),
                    Some(sender) => {
                        sender.validate()?;
                        need(
                            !sender.config().strict || sender.is_active(),
                            "enabled SmsSender",
                        );
                    }
                }
                #[cfg(not(feature = "sms"))]
                need(false, "SmsSender (feature sms)");
            }
            Action::Mail => {
                need(self.secrets.is_some(), "Secrets");
                #[cfg(feature = "mail")]
                match self.options.notify.mailer() {
                    None => need(false, "SmtpSender"),
                    Some(sender) => {
                        sender.validate()?;
                        need(
                            !sender.config().strict || sender.is_active(),
                            "enabled SmtpSender",
                        );
                    }
                }
                #[cfg(not(feature = "mail"))]
                need(false, "SmtpSender (feature mail)");
            }
        }
        if missing.is_empty() {
            Ok((action, rule))
        } else {
            Err(Error::Missing(format!(
                "{} {:?}: {}",
                node.id,
                node.kind,
                missing.join(", ")
            )))
        }
    }
}
