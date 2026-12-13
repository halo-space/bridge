#[cfg(feature = "sms")]
use super::SmsSender;
#[cfg(feature = "mail")]
use super::SmtpSender;
use crate::error::{Error, Result};

/// 只编译已开启的通道。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyChannel {
    #[cfg(feature = "mail")]
    Email,
    #[cfg(feature = "sms")]
    Sms,
}

/// 独立接入短信和邮件，缺少发送器时不模拟投递。
#[derive(Clone, Default)]
pub struct Notify {
    #[cfg(feature = "mail")]
    mail: Option<SmtpSender>,
    #[cfg(feature = "sms")]
    sms: Option<SmsSender>,
}

impl Notify {
    #[cfg(all(feature = "mail", feature = "sms"))]
    pub fn new(mailer: SmtpSender, sms: SmsSender) -> Self {
        Self::default().with_mail(mailer).with_sms(sms)
    }

    #[cfg(feature = "mail")]
    pub fn with_mail(mut self, mailer: SmtpSender) -> Self {
        self.mail = Some(mailer);
        self
    }

    #[cfg(feature = "sms")]
    pub fn with_sms(mut self, sms: SmsSender) -> Self {
        self.sms = Some(sms);
        self
    }

    #[cfg(feature = "mail")]
    pub fn mailer(&self) -> Option<&SmtpSender> {
        self.mail.as_ref()
    }

    #[cfg(feature = "sms")]
    pub fn sms(&self) -> Option<&SmsSender> {
        self.sms.as_ref()
    }

    pub fn is_active(&self, channel: NotifyChannel) -> bool {
        match channel {
            #[cfg(feature = "mail")]
            NotifyChannel::Email => self.mailer().is_some_and(SmtpSender::is_active),
            #[cfg(feature = "sms")]
            NotifyChannel::Sms => self.sms().is_some_and(SmsSender::is_active),
        }
    }

    /// 关闭通道时不会调用适配器，也不会报告模拟成功。
    pub fn simulated(&self, channel: NotifyChannel) -> bool {
        self.is_active(channel)
            && match channel {
                #[cfg(feature = "mail")]
                NotifyChannel::Email => self.mailer().is_some_and(SmtpSender::simulated),
                #[cfg(feature = "sms")]
                NotifyChannel::Sms => self.sms().is_some_and(SmsSender::simulated),
            }
    }

    pub async fn send_code(
        &self,
        channel: NotifyChannel,
        target: &str,
        code: &str,
        scene: &str,
        ttl: u64,
    ) -> Result<()> {
        #[cfg(not(feature = "mail"))]
        let _ = scene;
        match channel {
            #[cfg(feature = "mail")]
            NotifyChannel::Email => {
                self.mailer()
                    .ok_or_else(|| Error::Missing("SmtpSender".into()))?
                    .send_code(target, code, scene, ttl)
                    .await
            }
            #[cfg(feature = "sms")]
            NotifyChannel::Sms => {
                self.sms()
                    .ok_or_else(|| Error::Missing("SmsSender".into()))?
                    .send_code(target, code, ttl)
                    .await
            }
        }
    }
}

#[cfg(all(test, feature = "sms", feature = "mail"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_and_missing_channels_are_distinct() {
        let notify = Notify::new(
            SmtpSender::new(Default::default()),
            SmsSender::new(Default::default()),
        );
        for channel in [NotifyChannel::Email, NotifyChannel::Sms] {
            assert!(!notify.is_active(channel));
            assert!(!notify.simulated(channel));
            notify
                .send_code(channel, "test", "123456", "login", 300)
                .await
                .unwrap();
            assert!(matches!(
                Notify::default()
                    .send_code(channel, "test", "123456", "login", 300)
                    .await,
                Err(Error::Missing(_))
            ));
        }
    }
}
