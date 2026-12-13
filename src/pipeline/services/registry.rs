use super::Kind;
use std::collections::BTreeMap;
use std::sync::OnceLock;

use crate::pipeline::{
    Op,
    config::{node_code, node_op},
};

#[derive(Debug, Clone, Copy)]
pub(super) enum Action {
    Check,
    Risk,
    Password,
    Totp,
    IssueCode,
    VerifyCode,
    IssueCaptcha,
    VerifyCaptcha,
    IssueDevice,
    VerifyDevice,
    IssuePasskey,
    VerifyPasskey,
    Audit,
    Sms,
    Mail,
}

struct Table {
    values: BTreeMap<Op, BTreeMap<&'static str, Action>>,
}

impl Table {
    /// 进程内的能力绑定表。业务 Pipeline 配置仍由调用方按登录请求加载。
    fn builtins() -> Self {
        let mut table = Self {
            values: BTreeMap::new(),
        };
        table.add(Op::Check, &["identity", "present", "deny"], Action::Check);
        table.add(Op::Check, &["risk", "risk.score"], Action::Risk);
        table.add(Op::Issue, &["device"], Action::IssueDevice);
        table.add(Op::Issue, &["passkey"], Action::IssuePasskey);
        table.add(Op::Issue, &["sms", "email"], Action::IssueCode);
        let captchas = &[
            "captcha.image",
            "captcha.slider",
            "captcha.rotate",
            "captcha.click",
        ];
        table.add(Op::Issue, captchas, Action::IssueCaptcha);
        table.add(Op::Verify, captchas, Action::VerifyCaptcha);
        table.add(Op::Verify, &["captcha"], Action::VerifyCaptcha);
        table.add(Op::Verify, &["sms", "email"], Action::VerifyCode);
        table.add(Op::Verify, &["totp"], Action::Totp);
        table.add(
            Op::Verify,
            &[
                "password",
                "account.password",
                "email.password",
                "phone.password",
            ],
            Action::Password,
        );
        table.add(Op::Verify, &["device"], Action::VerifyDevice);
        table.add(Op::Verify, &["passkey"], Action::VerifyPasskey);
        table.add(Op::Effect, &["sms", "sms.send"], Action::Sms);
        table.add(Op::Effect, &["email", "email.send"], Action::Mail);
        table.add(
            Op::Effect,
            &[
                "audit",
                "auth.failed",
                "mfa.challenge",
                "mfa.passed",
                "mfa.failed",
                "passkey.success",
                "passkey.failed",
            ],
            Action::Audit,
        );
        table
    }

    fn add(&mut self, slot: Op, codes: &[&'static str], action: Action) {
        for code in codes {
            self.values.entry(slot).or_default().insert(*code, action);
        }
    }

    fn get(&self, kind: &Kind) -> Option<Action> {
        self.values
            .get(&node_op(kind))?
            .get(node_code(kind)?)
            .copied()
    }
}

pub(super) fn lookup(kind: &Kind) -> Option<Action> {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(Table::builtins).get(kind)
}
