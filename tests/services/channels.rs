use super::*;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Outbox(Arc<Mutex<Vec<String>>>);

#[cfg(feature = "sms")]
impl validator::sender::sms::Sender for Outbox {
    fn simulated(&self) -> bool {
        true
    }
    fn send<'a>(
        &'a self,
        phone: &'a str,
        code: &'a str,
        _: u64,
    ) -> validator::sender::sms::BoxFuture<'a> {
        Box::pin(async move {
            assert_eq!(phone, "13800138000");
            self.0.lock().unwrap().push(code.to_string());
            Ok(())
        })
    }
}

#[cfg(feature = "mail")]
impl validator::sender::mail::Sender for Outbox {
    fn simulated(&self) -> bool {
        true
    }
    fn send<'a>(
        &'a self,
        email: &'a str,
        subject: &'a str,
        _: &'a str,
        text: Option<&'a str>,
    ) -> validator::sender::mail::BoxFuture<'a> {
        Box::pin(async move {
            assert_eq!(email, "alice@example.org");
            let code = text
                .unwrap()
                .split(|c: char| !c.is_ascii_digit())
                .find(|s| s.len() == 6)
                .unwrap();
            assert!(!subject.contains(code));
            self.0.lock().unwrap().push(code.to_string());
            Ok(())
        })
    }
}

async fn login(method: &str, key: &str, target: &str, runner: impl Runner, outbox: Outbox) {
    let send = format!("{method}.send");
    let pipeline = Pipeline::new(
        "address",
        vec![
            Node::input("address", vec![key.into()]).edge(None::<String>, "issue"),
            Node::issue("issue", method).edge(None::<String>, "deliver"),
            Node::effect("deliver", &send).edge(None::<String>, "form"),
            Node::input("form", vec!["code".into()]).edge(None::<String>, "verify"),
            Node::verify("verify", method),
        ],
    );
    let cards = Cards::new()
        .add(Op::Issue, method)
        .add(Op::Effect, &send)
        .add(Op::Verify, method);
    cards.run(&pipeline, &runner).unwrap();
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    let submit = |run: &mut Run, node: &str, data| {
        pipeline
            .resume(
                run,
                Event::Input {
                    node: node.into(),
                    data,
                    at: 1,
                },
            )
            .unwrap()
    };
    submit(&mut run, "address", json!({(key):target}));
    assert!(
        matches!(pipeline.run(&mut run,&runner).await.unwrap(), Progress::Need{node,..} if node=="form")
    );
    assert_eq!(run.context.data["deliver"]["simulated"], true);
    assert_eq!(run.context.data["deliver"]["sent"], false);
    let codes = outbox.0.lock().unwrap().clone();
    assert_eq!(codes.len(), 1);
    submit(&mut run, "form", json!({"code":codes[0]}));
    assert_eq!(
        pipeline.run(&mut run, &runner).await.unwrap(),
        Progress::Done
    );
    assert_eq!(run.context.identity.unwrap().subject, "7");
}

#[cfg(feature = "sms")]
#[tokio::test]
async fn sms_login_without_a_mailer() {
    let outbox = Outbox::default();
    let sender = SmsSender::with(
        SmsConfig {
            enabled: true,
            ..Default::default()
        },
        outbox.clone(),
    );
    let svc = Services::new()
        .sms(sender)
        .secrets(Memory::default())
        .users(Accounts);
    assert!(!svc.supports(&Node::effect("deliver", "email.send")));
    login("sms", "phone", "13800138000", svc, outbox).await;
}

#[cfg(feature = "mail")]
#[tokio::test]
async fn mail_login_without_an_sms_sender() {
    let outbox = Outbox::default();
    let sender = SmtpSender::with(
        SmtpConfig {
            enabled: true,
            ..Default::default()
        },
        outbox.clone(),
    );
    let svc = Services::new()
        .mail(sender)
        .users(Accounts)
        .secrets(Memory::default());
    assert!(!svc.supports(&Node::effect("deliver", "sms.send")));
    login("email", "email", "alice@example.org", svc, outbox).await;
}
