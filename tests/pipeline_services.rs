use halo::bridge::captcha::{Answer, Kind};
use halo::bridge::{
    Context, Decision, Device, Devices, Event, Factors, Limits, Node, Notify, Passkeys, Pipeline,
    Progress, Rule, Secrets, Services, Users,
};
use halo::bridge::{Error, Events, TotpBinding, User};
use halo::bridge::{SmsConfig, SmsSender, SmtpConfig, SmtpSender};
use halo::factor::passkey::Passkey;
use halo::pkg::totp::Totp;
use halo::risk::{RiskConfig, RiskEngine};
use halo::validator::issuer::Code;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Mem {
    values: Arc<Mutex<HashMap<String, String>>>,
}

impl Mem {
    fn get_sync(&self, key: &str) -> Option<String> {
        self.values.lock().unwrap().get(key).cloned()
    }
}

impl Secrets for Mem {
    async fn set(&self, key: &str, value: &str, _ttl: u64) -> halo::Result<()> {
        self.values
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_string());
        Ok(())
    }

    async fn get(&self, key: &str) -> halo::Result<Option<String>> {
        Ok(self.get_sync(key))
    }

    async fn take(&self, key: &str) -> halo::Result<Option<String>> {
        Ok(self.values.lock().unwrap().remove(key))
    }

    async fn take_if(&self, key: &str, expected: &str) -> halo::Result<bool> {
        let mut values = self.values.lock().unwrap();
        if values.get(key).map(String::as_str) != Some(expected) {
            return Ok(false);
        }
        values.remove(key);
        Ok(true)
    }

    async fn del(&self, key: &str) -> halo::Result<()> {
        self.values.lock().unwrap().remove(key);
        Ok(())
    }

    async fn incr(&self, key: &str, _ttl: u64) -> halo::Result<u32> {
        let mut values = self.values.lock().unwrap();
        let next = values
            .get(key)
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(0)
            .saturating_add(1);
        values.insert(key.to_string(), next.to_string());
        Ok(next)
    }
}

#[derive(Clone)]
struct UserMem {
    user: User,
}

impl Users for UserMem {
    async fn find_by_username(&self, username: &str) -> halo::Result<Option<User>> {
        Ok((self.user.username == username).then(|| self.user.clone()))
    }

    async fn find_by_phone(&self, phone: &str) -> halo::Result<Option<User>> {
        Ok((self.user.phone.as_deref() == Some(phone)).then(|| self.user.clone()))
    }

    async fn find_by_email(&self, email: &str) -> halo::Result<Option<User>> {
        Ok((self.user.email.as_deref() == Some(email)).then(|| self.user.clone()))
    }
}

#[derive(Clone)]
struct FactorMem {
    binding: TotpBinding,
}

impl Factors for FactorMem {
    async fn find_totp(&self, _identity: &halo::Identity) -> halo::Result<Option<TotpBinding>> {
        Ok(Some(self.binding.clone()))
    }
}

#[derive(Clone, Default)]
struct BrokenFactors;

impl Factors for BrokenFactors {
    async fn find_totp(&self, _identity: &halo::Identity) -> halo::Result<Option<TotpBinding>> {
        Err(Error::StoreError("factor store unavailable".into()))
    }
}

#[derive(Clone, Default)]
struct PasskeyMem;

impl Passkeys for PasskeyMem {
    async fn save(&self, _subject: &str, _passkey: Passkey) -> halo::Result<()> {
        Err(Error::Internal("unused in this test".into()))
    }

    async fn find(&self, _credential_id: &str) -> halo::Result<Option<Passkey>> {
        Err(Error::Internal("unused in this test".into()))
    }

    async fn list(&self, _subject: &str) -> halo::Result<Vec<Passkey>> {
        Err(Error::Internal("unused in this test".into()))
    }

    async fn update(
        &self,
        _credential_id: &str,
        _old_count: u32,
        _passkey: Passkey,
    ) -> halo::Result<bool> {
        Err(Error::Internal("unused in this test".into()))
    }
}

#[derive(Clone, Default)]
struct EventMem {
    count: Arc<Mutex<u32>>,
}

impl Events for EventMem {
    async fn record_event(&self, _event: &halo::bridge::AuditEvent) -> halo::Result<()> {
        *self.count.lock().unwrap() += 1;
        Ok(())
    }
}

#[derive(Clone, Default)]
struct DeviceMem {
    device: Arc<Mutex<Option<Device>>>,
}

#[derive(Clone, Default)]
struct LimitMem {
    allow: Arc<Mutex<bool>>,
    calls: Arc<Mutex<u32>>,
}

impl Limits for LimitMem {
    async fn allow(&self, _key: &str, _limit: u32, _window_secs: u64) -> halo::Result<bool> {
        *self.calls.lock().unwrap() += 1;
        Ok(*self.allow.lock().unwrap())
    }

    async fn count(&self, _key: &str, rule: Rule) -> halo::Result<Decision> {
        Ok(Decision::Deny {
            retry_after: rule.lock,
        })
    }
}

impl Devices for DeviceMem {
    async fn save(&self, device: Device) -> halo::Result<()> {
        *self.device.lock().unwrap() = Some(device);
        Ok(())
    }

    async fn find(&self, device_id: &str) -> halo::Result<Option<Device>> {
        Ok(self
            .device
            .lock()
            .unwrap()
            .clone()
            .filter(|device| device.id == device_id))
    }

    async fn update(&self, device: Device) -> halo::Result<bool> {
        *self.device.lock().unwrap() = Some(device);
        Ok(true)
    }

    async fn revoke(&self, device_id: &str) -> halo::Result<bool> {
        let mut stored = self.device.lock().unwrap();
        if let Some(device) = stored.as_mut()
            && device.id == device_id
        {
            device.revoke();
            return Ok(true);
        }
        Ok(false)
    }
}

fn services(
    secrets: Mem,
    user: User,
    factors: FactorMem,
    events: EventMem,
) -> Services<Mem, UserMem, FactorMem, PasskeyMem, EventMem, DeviceMem> {
    let notify = Notify::new(
        SmtpSender::new(SmtpConfig::default()),
        SmsSender::new(SmsConfig::default()),
    );
    Services::new(
        secrets,
        UserMem { user },
        factors,
        PasskeyMem,
        events,
        DeviceMem::default(),
        notify,
    )
}

fn user() -> User {
    User {
        subject: "user:7".into(),
        username: "alice".into(),
        email: Some("alice@example.com".into()),
        phone: Some("13800138000".into()),
        password_hash: None,
        password_algorithm: None,
        is_active: true,
    }
}

#[tokio::test]
async fn pipeline_runs_captcha_sms_and_audit_without_node_dispatch_in_app() {
    let secrets = Mem::default();
    let events = EventMem::default();
    let events_counter = events.count.clone();
    let services = services(
        secrets.clone(),
        user(),
        FactorMem {
            binding: TotpBinding {
                secret: Totp::generate_secret(),
                enabled: true,
            },
        },
        events,
    );
    let mut captcha = Node::input(
        "captcha",
        vec![
            "id".into(),
            "captcha_type".into(),
            "text".into(),
            "offset_x".into(),
            "angle".into(),
            "points".into(),
        ],
    );
    for field in ["text", "angle", "points"] {
        captcha.input.get_mut(field).unwrap().required = false;
    }
    let pipeline = Pipeline::new(
        "phone",
        vec![
            Node::input("phone", vec!["phone".into()]).edge(None::<String>, "captcha_issue"),
            Node::issue("captcha_issue", "captcha.slider").edge(None::<String>, "captcha"),
            captcha.edge(None::<String>, "captcha_verify"),
            Node::verify("captcha_verify", "captcha.slider")
                .edge(None::<String>, "issue")
                .limit(3),
            Node::issue("issue", "sms")
                .args(serde_json::json!({ "scene": "signin" }))
                .edge(None::<String>, "send"),
            Node::effect("send", "sms.send").edge(None::<String>, "code"),
            Node::input("code", vec!["code".into()]).edge(None::<String>, "verify"),
            Node::verify("verify", "sms").edge(None::<String>, "audit"),
            Node::effect("audit", "audit"),
        ],
    );

    let (mut run, progress) = pipeline
        .start(Context {
            ..Context::default()
        })
        .unwrap();
    assert!(matches!(progress, Progress::Need { ref node, .. } if node == "phone"));

    let progress = pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "phone".into(),
                data: serde_json::json!({ "phone": "13800138000" }),
                at: 1,
            },
        )
        .unwrap();
    assert!(matches!(progress, Progress::Need { ref node, .. } if node == "captcha_issue"));
    let progress = pipeline.run(&mut run, &services).await.unwrap();
    assert!(matches!(progress, Progress::Need { ref node, .. } if node == "captcha"));

    let challenge = run.context.data["captcha_issue"]["challenge"].clone();
    let captcha_id = challenge["id"].as_str().unwrap().to_string();
    let target = secrets
        .get_sync(&format!("cap:{captcha_id}"))
        .unwrap()
        .parse::<i32>()
        .unwrap();

    let progress = pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "captcha".into(),
                data: serde_json::to_value(Answer {
                    id: captcha_id,
                    captcha_type: Kind::Slider,
                    text: None,
                    offset_x: Some(target),
                    angle: None,
                    points: None,
                })
                .unwrap(),
                at: 2,
            },
        )
        .unwrap();
    assert!(matches!(progress, Progress::Need { ref node, .. } if node == "captcha_verify"));
    let progress = pipeline.run(&mut run, &services).await.unwrap();
    assert!(matches!(progress, Progress::Need { ref node, .. } if node == "code"));

    let code = secrets
        .get_sync(&Code::key("signin", "13800138000"))
        .expect("pipeline issued a code");
    let progress = pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "code".into(),
                data: serde_json::json!({ "code": code }),
                at: 3,
            },
        )
        .unwrap();
    assert!(matches!(progress, Progress::Need { ref node, .. } if node == "verify"));
    let progress = pipeline.run(&mut run, &services).await.unwrap();
    assert_eq!(progress, Progress::Done);
    assert_eq!(*events_counter.lock().unwrap(), 1);
    let identity = run.context.identity.expect("identity");
    assert_eq!(identity.provider, "local");
    assert_eq!(identity.subject, "user:7");
    assert_eq!(identity.name.as_deref(), Some("alice"));
    assert_eq!(identity.email.as_deref(), Some("alice@example.com"));
    assert_eq!(identity.phone.as_deref(), Some("13800138000"));
}

#[tokio::test]
async fn pipeline_runs_totp_and_password_verifiers() {
    let secret = Totp::generate_secret();
    let user = user();
    let factors = FactorMem {
        binding: TotpBinding {
            secret: secret.clone(),
            enabled: true,
        },
    };
    let services = services(Mem::default(), user, factors, EventMem::default());
    let now = halo::pkg::time::now() as u64;
    let code = Totp::generate_code(&secret, now).unwrap();
    let pipeline = Pipeline::new("totp", vec![Node::verify("totp", "totp")]);
    let (mut run, _) = pipeline
        .start(Context {
            ..Context::default()
        })
        .unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "totp".into(),
                data: serde_json::json!({ "account": "alice", "code": code, "timestamp": now }),
                at: 1,
            },
        )
        .unwrap();
    assert_eq!(
        pipeline.run(&mut run, &services).await.unwrap(),
        Progress::Done
    );
}

#[tokio::test]
async fn services_convert_auth_failures_into_pipeline_progress() {
    let services = services(
        Mem::default(),
        user(),
        FactorMem {
            binding: TotpBinding {
                secret: Totp::generate_secret(),
                enabled: true,
            },
        },
        EventMem::default(),
    );
    let pipeline = Pipeline::new("totp", vec![Node::verify("totp", "totp").retries(1)]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "totp".into(),
                data: serde_json::json!({
                    "account": "alice",
                    "code": "000000",
                    "timestamp": halo::pkg::time::now(),
                }),
                at: 1,
            },
        )
        .unwrap();

    assert!(matches!(
        pipeline.run(&mut run, &services).await.unwrap(),
        Progress::Retry { ref node, .. } if node == "totp"
    ));
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "totp".into(),
                data: serde_json::json!({
                    "account": "alice",
                    "code": "000000",
                    "timestamp": halo::pkg::time::now(),
                }),
                at: 2,
            },
        )
        .unwrap();
    assert!(matches!(
        pipeline.run(&mut run, &services).await.unwrap(),
        Progress::Deny { ref node, .. } if node == "totp"
    ));
}

#[tokio::test]
async fn services_keep_operational_failures_as_errors() {
    let notify = Notify::new(
        SmtpSender::new(SmtpConfig::default()),
        SmsSender::new(SmsConfig::default()),
    );
    let services = Services::new(
        Mem::default(),
        UserMem { user: user() },
        BrokenFactors,
        PasskeyMem,
        EventMem::default(),
        DeviceMem::default(),
        notify,
    );
    let pipeline = Pipeline::new("totp", vec![Node::verify("totp", "totp")]);
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "totp".into(),
                data: serde_json::json!({
                    "account": "alice",
                    "code": "000000",
                    "timestamp": halo::pkg::time::now(),
                }),
                at: 1,
            },
        )
        .unwrap();

    let node = Node::verify("totp", "totp");
    let context = Context {
        data: [(
            "totp".into(),
            serde_json::json!({
                "account": "alice",
                "code": "000000",
                "timestamp": halo::pkg::time::now(),
            }),
        )]
        .into_iter()
        .collect(),
        ..Context::default()
    };
    assert!(matches!(
        <Services<Mem, UserMem, BrokenFactors, PasskeyMem, EventMem, DeviceMem> as halo::bridge::Runner>::run(
            &services,
            &node,
            &context,
        )
        .await,
        Err(Error::StoreError(message)) if message == "factor store unavailable"
    ));
}

#[tokio::test]
async fn services_apply_callers_limits_to_issue_nodes() {
    let limits = LimitMem {
        allow: Arc::new(Mutex::new(false)),
        calls: Arc::new(Mutex::new(0)),
    };
    let calls = limits.calls.clone();
    let services = services(
        Mem::default(),
        user(),
        FactorMem {
            binding: TotpBinding {
                secret: Totp::generate_secret(),
                enabled: true,
            },
        },
        EventMem::default(),
    )
    .limits(limits);
    let pipeline = Pipeline::new(
        "phone",
        vec![
            Node::input("phone", vec!["phone".into()]).edge(None::<String>, "issue"),
            Node::issue("issue", "sms")
                .args(serde_json::json!({ "limit": 1, "window": 60 }))
                .edge(None::<String>, "done"),
            Node::effect("done", "audit"),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "phone".into(),
                data: serde_json::json!({ "phone": "13800138000" }),
                at: 1,
            },
        )
        .unwrap();
    let error = pipeline.run(&mut run, &services).await.unwrap_err();
    assert!(error.to_string().contains("Rate limit exceeded"));
    assert_eq!(*calls.lock().unwrap(), 1);
}

#[tokio::test]
async fn services_can_route_risk_checks() {
    let services = services(
        Mem::default(),
        user(),
        FactorMem {
            binding: TotpBinding {
                secret: Totp::generate_secret(),
                enabled: true,
            },
        },
        EventMem::default(),
    )
    .risk(RiskEngine::new(RiskConfig::default()));
    let pipeline = Pipeline::new(
        "risk_input",
        vec![
            Node::input("risk_input", vec!["context".into(), "history".into()])
                .edge(None::<String>, "risk"),
            Node::check("risk", "risk")
                .edge(Some("allow"), "done")
                .edge(Some("mfa"), "mfa")
                .edge(Some("block"), "blocked"),
            Node::effect("done", "audit"),
            Node::effect("mfa", "audit"),
            Node::effect("blocked", "audit"),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "risk_input".into(),
                data: serde_json::json!({
                    "context": {
                        "client_ip": "1.1.1.1",
                        "user_agent": "Halo",
                        "geo_country": "CN",
                        "geo_city": "Beijing",
                        "timestamp": 2000,
                        "consecutive_failed_attempts": 0
                    },
                    "history": {
                        "known_ips": ["1.1.1.1"],
                        "known_user_agents": ["Halo"],
                        "last_country": "CN",
                        "last_login_at": 1000,
                        "last_ip": "1.1.1.1"
                    }
                }),
                at: 1,
            },
        )
        .unwrap();
    assert_eq!(
        pipeline.run(&mut run, &services).await.unwrap(),
        Progress::Done
    );
    assert_eq!(run.context.data["risk"]["decision"], "Allow");
}

#[derive(Default)]
struct Failures(std::sync::atomic::AtomicUsize);
impl Limits for Failures {
    async fn allow(&self, _: &str, _: u32, _: u64) -> halo::Result<bool> {
        Ok(true)
    }
    async fn count(&self, _: &str, _: Rule) -> halo::Result<Decision> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Decision::Allow)
    }
}

#[tokio::test]
async fn storage_error_requires_new_input_without_counting_a_user_failure() {
    let services = Services::new(
        Mem::default(),
        UserMem { user: user() },
        BrokenFactors,
        PasskeyMem,
        EventMem::default(),
        DeviceMem::default(),
        Notify::new(
            SmtpSender::new(SmtpConfig::default()),
            SmsSender::new(SmsConfig::default()),
        ),
    )
    .limits(Failures::default());
    let p = Pipeline::new(
        "v",
        vec![
            Node::verify("v", "totp")
                .retries(1)
                .args(serde_json::json!({"limit":2,"window":10})),
        ],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    p.resume(
        &mut r,
        Event::Input {
            node: "v".into(),
            data: serde_json::json!({"account":"alice","code":"000000"}),
            at: 1,
        },
    )
    .unwrap();
    assert!(matches!(
        p.run(&mut r, &services).await.unwrap(),
        Progress::Retry { .. }
    ));
    assert_eq!(
        services.limits.0.load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert!(!r.submitted.contains("v"));
    let mut restored = p.restore(&serde_json::to_vec(&r).unwrap(), 1).unwrap();
    assert!(
        matches!(p.run(&mut restored,&services).await.unwrap(),Progress::Need{node,..} if node=="v")
    );
}

#[tokio::test]
async fn totp_uses_server_time_and_records_only_invalid_codes() {
    let secret = Totp::generate_secret();
    let services = services(
        Mem::default(),
        user(),
        FactorMem {
            binding: TotpBinding {
                secret: secret.clone(),
                enabled: true,
            },
        },
        EventMem::default(),
    )
    .limits(Failures::default());
    let p = Pipeline::new(
        "v",
        vec![Node::verify("v", "totp").args(serde_json::json!({"limit":2,"window":10}))],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    let now = halo::pkg::time::now() as u64;
    let old = (1..100)
        .map(|i| i * 30)
        .find(|ts| {
            !Totp::verify_code(&secret, &Totp::generate_code(&secret, *ts).unwrap(), now).unwrap()
        })
        .unwrap();
    let old_code = Totp::generate_code(&secret, old).unwrap();
    p.resume(
        &mut r,
        Event::Input {
            node: "v".into(),
            data: serde_json::json!({"account":"alice","code":old_code,"timestamp":old}),
            at: 1,
        },
    )
    .unwrap();
    assert!(matches!(
        p.run(&mut r, &services).await.unwrap(),
        Progress::Deny { .. }
    ));
    assert_eq!(
        services.limits.0.load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    let code = Totp::generate_code(&secret, now).unwrap();
    p.resume(
        &mut r,
        Event::Input {
            node: "v".into(),
            data: serde_json::json!({"account":"alice","code":code,"timestamp":old}),
            at: 1,
        },
    )
    .unwrap();
    assert_eq!(p.run(&mut r, &services).await.unwrap(), Progress::Done);
}
#[test]
fn captcha_issue_requires_an_explicit_kind() {
    use halo::bridge::Runner;
    let svc = services(
        Mem::default(),
        user(),
        FactorMem {
            binding: TotpBinding {
                secret: Totp::generate_secret(),
                enabled: true,
            },
        },
        EventMem::default(),
    );
    assert!(!svc.supports(&Node::issue("x", "captcha")));
    for kind in ["image", "slider", "rotate", "click"] {
        assert!(svc.supports(&Node::issue("x", format!("captcha.{kind}"))));
    }
}

#[tokio::test]
async fn device_time_comes_from_the_server_and_nonce_is_single_use() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sad_rsa::pkcs8::{EncodePublicKey, LineEnding};
    use sad_rsa::sha2::{Digest, Sha256};
    use sad_rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};

    let secrets = Mem::default();
    let services = services(
        secrets.clone(),
        user(),
        FactorMem {
            binding: TotpBinding {
                secret: Totp::generate_secret(),
                enabled: true,
            },
        },
        EventMem::default(),
    );
    let key = RsaPrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let public = RsaPublicKey::from(&key)
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let device = Device::new("laptop", "alice", "test", public, 1);
    let nonce = device.issue_nonce(&secrets, 300).await.unwrap();
    services.devices.save(device).await.unwrap();
    let pipeline = Pipeline::new("v", vec![Node::verify("v", "device")]);
    let now = halo::pkg::time::now();
    // 过期签名即使自报了匹配的当前时间和更长窗口也必须被拒绝。
    // 随后的有效签名应成功一次，重复使用同一个 nonce 必须失败。
    for (at, accepted) in [(now - 3600, false), (now, true), (now, false)] {
        let digest = Sha256::digest(format!("laptop:{nonce}:{at}").as_bytes());
        let signature = key.sign(Pkcs1v15Sign::new::<Sha256>(), &digest).unwrap();
        let (mut run, _) = pipeline.start(Context::default()).unwrap();
        pipeline
            .resume(
                &mut run,
                Event::Input {
                    node: "v".into(),
                    at,
                    data: serde_json::json!({
                        "device_id":"laptop", "nonce":nonce, "at":at,
                        "now":at, "window":7200, "signature":URL_SAFE_NO_PAD.encode(signature)
                    }),
                },
            )
            .unwrap();
        let result = pipeline.run(&mut run, &services).await.unwrap();
        if accepted {
            assert_eq!(result, Progress::Done);
            assert_eq!(run.context.identity.unwrap().subject, "alice");
        } else {
            assert!(matches!(result, Progress::Deny { .. }));
            assert!(run.context.identity.is_none());
        }
    }
}
