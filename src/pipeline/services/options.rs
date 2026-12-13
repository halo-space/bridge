use super::*;
use crate::pkg::password::Codecs;
#[cfg(feature = "sms")]
use crate::validator::sender::SmsSender;
#[cfg(feature = "mail")]
use crate::validator::sender::SmtpSender;

pub(super) struct Options {
    pub risk: Option<RiskEngine>,
    #[cfg(any(feature = "mail", feature = "sms"))]
    pub notify: Notify,
    pub codecs: Codecs,
    pub totp: verifier::Totp,
    pub captcha_issue: CaptchaIssue,
    pub captcha_verify: CaptchaVerify,
    #[cfg(feature = "passkey")]
    pub passkey_issue: Option<PasskeyIssue>,
    #[cfg(feature = "passkey")]
    pub passkey_verify: Option<PasskeyVerify>,
    pub code_ttl: u64,
    pub code_digits: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            risk: None,
            #[cfg(any(feature = "mail", feature = "sms"))]
            notify: Notify::default(),
            codecs: Codecs::default(),
            totp: verifier::Totp::default(),
            captcha_issue: CaptchaIssue::default(),
            captcha_verify: CaptchaVerify::default(),
            #[cfg(feature = "passkey")]
            passkey_issue: None,
            #[cfg(feature = "passkey")]
            passkey_verify: None,
            code_ttl: 300,
            code_digits: 6,
        }
    }
}

impl<S, U, F, P, E, D, L> Services<S, U, F, P, E, D, L> {
    /// 用户名、手机号和邮箱密码校验共用这一组算法。
    pub fn codecs(mut self, codecs: Codecs) -> Self {
        self.options.codecs = codecs;
        self
    }

    #[cfg(feature = "sms")]
    pub fn sms(mut self, sender: SmsSender) -> Self {
        self.options.notify = self.options.notify.with_sms(sender);
        self
    }

    #[cfg(feature = "mail")]
    pub fn mail(mut self, sender: SmtpSender) -> Self {
        self.options.notify = self.options.notify.with_mail(sender);
        self
    }
    /// 设置服务端动态码时间容差，绑定参数仍由 Factors 按身份提供。
    pub fn totp(mut self, verifier: verifier::Totp) -> Self {
        self.options.totp = verifier;
        self
    }

    pub fn captcha_verify(mut self, captcha: CaptchaVerify) -> Self {
        self.options.captcha_verify = captcha;
        self
    }

    /// 注入可选风险引擎；未注入时，`check(risk)` 会返回不支持。
    pub fn risk(mut self, engine: RiskEngine) -> Self {
        self.options.risk = Some(engine);
        self
    }

    pub fn captcha_issue(mut self, issuer: CaptchaIssue) -> Self {
        self.options.captcha_issue = issuer;
        self
    }

    #[cfg(feature = "passkey")]
    pub fn passkey_issue(mut self, passkey: PasskeyIssue) -> Self {
        self.options.passkey_issue = Some(passkey);
        self
    }

    #[cfg(feature = "passkey")]
    pub fn passkey_verify(mut self, passkey: PasskeyVerify) -> Self {
        self.options.passkey_verify = Some(passkey);
        self
    }

    pub fn code(mut self, ttl: u64, digits: usize) -> Self {
        self.options.code_ttl = ttl.max(1);
        self.options.code_digits = digits.clamp(4, 12);
        self.options.captcha_verify = self.options.captcha_verify.ttl(self.options.code_ttl);
        self
    }
}
