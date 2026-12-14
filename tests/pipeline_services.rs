use halo::bridge::captcha::{Answer, Kind};
use halo::bridge::{
    Context, Decision, Device, Devices, Event, Factors, Limits, Node, Passkeys, Pipeline, Progress,
    Reason, Rule, Secrets, Services, Users,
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
    async fn save(&self, _passkey: Passkey) -> halo::Result<()> {
        Err(Error::Internal("unused in this test".into()))
    }

    async fn find(&self, _credential_id: &str) -> halo::Result<Option<Passkey>> {
        Err(Error::Internal("unused in this test".into()))
    }

    async fn list(&self, _identity: &halo::Identity) -> halo::Result<Vec<Passkey>> {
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
    events: Arc<Mutex<Vec<halo::AuditEvent>>>,
    count: Arc<Mutex<u32>>,
}

impl Events for EventMem {
    async fn record_event(&self, _event: &halo::bridge::AuditEvent) -> halo::Result<()> {
        self.events.lock().unwrap().push(_event.clone());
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
    async fn allow(&self, _key: &str, rule: Rule) -> halo::Result<Decision> {
        *self.calls.lock().unwrap() += 1;
        Ok(if *self.allow.lock().unwrap() {
            Decision::Allow
        } else {
            Decision::Limited {
                retry_after: Some(rule.window),
            }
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
    Services::new()
        .secrets(secrets)
        .users(UserMem { user })
        .factors(factors)
        .passkeys(PasskeyMem)
        .events(events)
        .devices(DeviceMem::default())
        .mail(SmtpSender::new(SmtpConfig::default()))
        .sms(SmsSender::new(SmsConfig::default()))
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
                config: Default::default(),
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
            config: Default::default(),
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
                config: Default::default(),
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
                    "code": "invalid",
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
                    "code": "invalid",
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
    let services = Services::new()
        .users(UserMem { user: user() })
        .factors(BrokenFactors);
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
        halo::bridge::Runner::run(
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
                config: Default::default(),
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
    assert_eq!(
        pipeline.run(&mut run, &services).await.unwrap(),
        Progress::Retry {
            node: "issue".into(),
            reason: Reason::Limited {
                retry_after: Some(60)
            },
        }
    );
    assert_eq!(*calls.lock().unwrap(), 1);
    assert!(
        services
            .secrets
            .as_ref()
            .unwrap()
            .values
            .lock()
            .unwrap()
            .is_empty()
    );
    *services.limits.as_ref().unwrap().allow.lock().unwrap() = true;
    let mut run = pipeline
        .restore(&serde_json::to_vec(&run).unwrap(), 1)
        .unwrap();
    assert_eq!(
        pipeline.run(&mut run, &services).await.unwrap(),
        Progress::Done
    );
    assert_eq!(*calls.lock().unwrap(), 2);
    assert_eq!(
        services
            .secrets
            .as_ref()
            .unwrap()
            .values
            .lock()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn services_can_route_risk_checks() {
    let services = services(
        Mem::default(),
        user(),
        FactorMem {
            binding: TotpBinding {
                config: Default::default(),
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
            Node::input("mfa", vec!["code".into()]).edge(None::<String>, "totp"),
            Node::verify("totp", "totp").edge(None::<String>, "done"),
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
    let (mut r, _) = pipeline
        .start(Context {
            identity: Some(user().identity()),
            ..Default::default()
        })
        .unwrap();
    submit(
        &pipeline,
        &mut r,
        serde_json::json!({
            "context":{"client_ip":"1.1.1.1","user_agent":"Halo","timestamp":2000,"consecutive_failed_attempts":3},
            "history":{"known_ips":[],"known_user_agents":[]}
        }),
    );
    assert!(
        matches!(pipeline.run(&mut r,&services).await.unwrap(),Progress::Need{node,fields,..} if node=="mfa" && fields==["code"])
    );
    assert!(!r.completed.contains("done"));
    let code = Totp::generate_code(
        &services.factors.as_ref().unwrap().binding.secret,
        halo::pkg::time::now() as u64,
    )
    .unwrap();
    submit(&pipeline, &mut r, serde_json::json!({"code":code}));
    assert_eq!(
        pipeline.run(&mut r, &services).await.unwrap(),
        Progress::Done
    );
    assert!(r.completed.contains("totp"));
}

#[derive(Default)]
struct Failures(std::sync::atomic::AtomicUsize);
impl Limits for Failures {
    async fn allow(&self, _: &str, _: Rule) -> halo::Result<Decision> {
        Ok(Decision::Allow)
    }
    async fn count(&self, _: &str, _: Rule) -> halo::Result<Decision> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Decision::Allow)
    }
}

#[tokio::test]
async fn storage_error_requires_new_input_without_counting_a_user_failure() {
    let services = Services::new()
        .users(UserMem { user: user() })
        .factors(BrokenFactors)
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
    assert_eq!(
        p.run(&mut r, &services).await.unwrap(),
        Progress::Retry {
            node: "v".into(),
            reason: Reason::Unavailable,
        }
    );
    assert_eq!(
        services
            .limits
            .as_ref()
            .unwrap()
            .0
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert!(!r.submitted.contains("v"));
    let mut restored = p.restore(&serde_json::to_vec(&r).unwrap(), 1).unwrap();
    assert!(
        matches!(p.run(&mut restored,&services).await.unwrap(),Progress::Need{node,..} if node=="v")
    );
    submit(&p, &mut restored, serde_json::json!({"code":"000000"}));
    assert!(matches!(
        p.run(&mut restored, &services).await,
        Err(Error::StoreError(_))
    ));
    assert!(restored.denied.is_none());
    assert_eq!(
        services
            .limits
            .as_ref()
            .unwrap()
            .0
            .load(std::sync::atomic::Ordering::Relaxed),
        0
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
                config: Default::default(),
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
        Progress::Deny {
            reason: Reason::InvalidCode,
            ..
        }
    ));
    assert_eq!(
        services
            .limits
            .as_ref()
            .unwrap()
            .0
            .load(std::sync::atomic::Ordering::Relaxed),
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
                config: Default::default(),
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
                config: Default::default(),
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
    let device = Device::new(
        "laptop",
        &halo::Identity::new("local", "alice"),
        "test",
        public,
        1,
    );
    let nonce = device.issue_nonce(&secrets, 300).await.unwrap();
    services
        .devices
        .as_ref()
        .unwrap()
        .save(device)
        .await
        .unwrap();
    let pipeline = Pipeline::new("v", vec![Node::verify("v", "device")]);
    let now = halo::pkg::time::now();
    // 过期签名即使自报了匹配的当前时间和更长窗口也必须被拒绝。
    // 随后的有效签名应成功一次，重复使用同一个 nonce 必须失败。
    for (at, accepted, other) in [
        (now - 3600, false, false),
        (now, false, true),
        (now, true, false),
        (now, false, false),
    ] {
        let digest = Sha256::digest(format!("laptop:{nonce}:{at}").as_bytes());
        let signature = key.sign(Pkcs1v15Sign::new::<Sha256>(), &digest).unwrap();
        let mut ctx = Context::default();
        if other {
            ctx.identity = Some(halo::Identity::new("github", "alice"));
        }
        let (mut run, _) = pipeline.start(ctx).unwrap();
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
            let identity = run.context.identity.unwrap();
            assert_eq!(identity.subject, "alice");
            assert_eq!(identity.provider, "local");
        } else {
            assert!(matches!(result, Progress::Deny { .. }));
            assert_eq!(run.context.identity.is_some(), other);
        }
    }
}

fn defaults() -> Services<Mem, UserMem, FactorMem, PasskeyMem, EventMem, DeviceMem> {
    services(
        Mem::default(),
        user(),
        FactorMem {
            binding: TotpBinding {
                config: Default::default(),
                secret: Totp::generate_secret(),
                enabled: true,
            },
        },
        EventMem::default(),
    )
}

fn submit(p: &Pipeline, run: &mut halo::Run, data: serde_json::Value) {
    let node = run.current.clone().unwrap();
    p.resume(run, Event::Input { node, data, at: 1 }).unwrap();
}

#[tokio::test]
async fn second_totp_uses_the_confirmed_identity_after_restore() {
    use halo::{Algorithm, Password};
    let mut svc = defaults();
    svc.users.as_mut().unwrap().user.password_hash =
        Some(Password::hash("test-password", Algorithm::Argon2id).unwrap());
    for (field, value, method) in [
        ("account", "alice", "password"),
        ("phone", "13800138000", "phone.password"),
        ("email", "alice@example.com", "email.password"),
    ] {
        let p = Pipeline::new(
            "first",
            vec![
                Node::verify("first", method).edge(None::<String>, "code"),
                Node::input("code", vec!["code".into()]).edge(None::<String>, "verify"),
                Node::verify("verify", "totp"),
            ],
        );
        let (mut r, _) = p.start(Context::default()).unwrap();
        submit(
            &p,
            &mut r,
            serde_json::json!({(field):value,"password":"test-password"}),
        );
        assert!(
            matches!(p.run(&mut r,&svc).await.unwrap(),Progress::Need{node,..} if node=="code")
        );
        let mut r = p.restore(&serde_json::to_vec(&r).unwrap(), 1).unwrap();
        let code = Totp::generate_code(
            &svc.factors.as_ref().unwrap().binding.secret,
            halo::pkg::time::now() as u64,
        )
        .unwrap();
        submit(&p, &mut r, serde_json::json!({"code":code}));
        assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
        assert_eq!(r.context.identity.unwrap().subject, "user:7");
    }
}

#[tokio::test]
async fn retry_only_asks_for_the_code_and_preserves_the_destination() {
    let svc = defaults();
    for with_check in [false, true] {
        let mut nodes = vec![
            Node::input("phone", vec!["phone".into()])
                .edge(None::<String>, if with_check { "present" } else { "sms" }),
            Node::issue("sms", "sms").edge(None::<String>, "entry"),
            Node::input("entry", vec!["code".into()]).edge(None::<String>, "verify"),
            Node::verify("verify", "sms").retries(1),
        ];
        if with_check {
            nodes.push(Node::check("present", "present").edge(None::<String>, "sms"));
        }
        let p = Pipeline::new("phone", nodes);
        let (mut r, _) = p.start(Context::default()).unwrap();
        submit(&p, &mut r, serde_json::json!({"phone":"13800138000"}));
        assert!(
            matches!(p.run(&mut r,&svc).await.unwrap(),Progress::Need{node,..} if node=="entry")
        );
        let valid = svc
            .secrets
            .as_ref()
            .unwrap()
            .get_sync(&Code::key("login_sms", "13800138000"))
            .unwrap();
        submit(&p, &mut r, serde_json::json!({"code":"incorrect"}));
        assert!(matches!(
            p.run(&mut r, &svc).await.unwrap(),
            Progress::Retry {
                reason: Reason::InvalidCode,
                ..
            }
        ));
        let bytes = serde_json::to_vec(&r).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("incorrect"));
        let mut r = p.restore(&bytes, 1).unwrap();
        assert!(
            matches!(p.run(&mut r,&svc).await.unwrap(),Progress::Need{fields,..} if fields==["code"])
        );
        submit(&p, &mut r, serde_json::json!({"code":valid}));
        assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
    }
}

#[tokio::test]
async fn disabled_channels_do_not_claim_delivery() {
    use halo::{Cards, Op};
    for (kind, field, target) in [
        ("sms", "phone", "13800138000"),
        ("email", "email", "alice@example.com"),
    ] {
        let svc = defaults();
        let send = format!("{kind}.send");
        let p = Pipeline::new(
            "form",
            vec![
                Node::input("form", vec![field.into()]).edge(None::<String>, "issue"),
                Node::issue("issue", kind).edge(None::<String>, "send"),
                Node::effect("send", &send),
            ],
        );
        let (mut r, _) = p.start(Context::default()).unwrap();
        submit(&p, &mut r, serde_json::json!({(field):target}));
        assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
        assert_eq!(r.context.data["send"]["sent"], false);
        assert_eq!(r.context.data["send"]["simulated"], false);
        let strict = defaults()
            .mail(SmtpSender::new(SmtpConfig {
                strict: true,
                ..Default::default()
            }))
            .sms(SmsSender::new(SmsConfig {
                strict: true,
                ..Default::default()
            }));
        assert!(
            Cards::new()
                .add(Op::Issue, kind)
                .add(Op::Effect, &send)
                .run(&p, &strict)
                .is_err()
        );
    }
}

#[tokio::test]
async fn login_scene_and_default_factors_use_the_same_keys() {
    use halo::factor::basic::code::{Email, Sms};
    let svc = defaults();
    for target in ["13800138000", "alice@example.com"] {
        let key = Code::scene_key(halo::Scene::Login, target);
        let code = Code::issue(svc.secrets.as_ref().unwrap(), &key, 60, 6)
            .await
            .unwrap();
        let result = if target.contains('@') {
            Email::authenticate(
                svc.users.as_ref().unwrap(),
                svc.secrets.as_ref().unwrap(),
                target,
                &code,
            )
            .await
        } else {
            Sms::authenticate(
                svc.users.as_ref().unwrap(),
                svc.secrets.as_ref().unwrap(),
                target,
                &code,
            )
            .await
        };
        assert_eq!(result.unwrap().subject, "user:7");
    }
}

#[test]
fn publishing_checks_the_builtin_field_names_and_complete_output() {
    use halo::{Cards, Op, PipelineConfig};
    let svc = defaults();
    let config: PipelineConfig = serde_json::from_value(
        serde_json::json!({"start":"v","nodes":[{"id":"v","type":"verify","code":"password"}]}),
    )
    .unwrap();
    for (account, partial) in [("account", false), ("username", false), ("account", true)] {
        let mut cards = Cards::new()
            .field(Op::Verify, "password", account, "string", false)
            .field(Op::Verify, "password", "password", "string", true)
            .output(Op::Verify, "password", "authenticated", "boolean", false);
        if !partial {
            cards = cards.output(Op::Verify, "password", "subject", "string", false);
        }
        let p = config.compile_with(&cards).unwrap();
        assert_eq!(
            cards.run(&p, &svc).is_ok(),
            account == "account" && !partial
        );
    }
}

#[tokio::test]
async fn blocked_risk_stays_denied_after_auditing_and_restore() {
    for audit in ["auth.failed", "audit"] {
        let svc = defaults().risk(RiskEngine::new(RiskConfig::default()));
        let p = Pipeline::new(
            "request",
            vec![
                Node::input("request", vec!["context".into(), "history".into()])
                    .edge(None::<String>, "risk"),
                Node::check("risk", "risk").edge(Some("block"), "blocked"),
                Node::effect("blocked", audit).once(true),
            ],
        );
        let (mut r, _) = p
            .start(Context {
                identity: Some(user().identity()),
                ..Default::default()
            })
            .unwrap();
        submit(
            &p,
            &mut r,
            serde_json::json!({"context":{"client_ip":"127.0.0.1","user_agent":"test","timestamp":2000,"consecutive_failed_attempts":9},"history":{"known_ips":[],"known_user_agents":[]}}),
        );
        assert!(
            matches!(p.execute(&mut r,&svc).await.unwrap(), Progress::Need{node,..} if node=="blocked")
        );
        let mut r = p.restore(&serde_json::to_vec(&r).unwrap(), 1).unwrap();
        let result = p.run(&mut r, &svc).await.unwrap();
        assert!(matches!(&result,Progress::Deny{node,..} if node=="risk"));
        assert_eq!(p.run(&mut r, &svc).await.unwrap(), result);
        let events = svc.events.as_ref().unwrap().events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, halo::AuditOutcome::Denied);
        assert_ne!(events[0].event_type, halo::AuditEventType::AuthSuccess);
        assert!(r.effects.contains_key("blocked"));
    }
}

#[tokio::test]
async fn failure_audit_is_not_a_success_event() {
    let svc = defaults();
    for code in ["auth.failed", "mfa.failed", "passkey.failed"] {
        let p = Pipeline::new("audit", vec![Node::effect("audit", code)]);
        let (mut r, _) = p.start(Context::default()).unwrap();
        p.run(&mut r, &svc).await.unwrap();
        assert_eq!(
            svc.events
                .as_ref()
                .unwrap()
                .events
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .outcome,
            halo::AuditOutcome::Failure
        );
    }
}

#[tokio::test]
async fn explicit_denial_and_unrouted_risk_block_are_terminal() {
    let svc = defaults().risk(RiskEngine::new(RiskConfig::default()));
    for code in ["risk", "risk.score", "deny"] {
        let p = Pipeline::new(
            "input",
            vec![
                Node::input("input", vec!["context".into(), "history".into()])
                    .edge(None::<String>, "policy"),
                Node::check("policy", code).edge(None::<String>, "success"),
                Node::effect("success", "audit"),
            ],
        );
        let (mut r, _) = p.start(Context::default()).unwrap();
        submit(
            &p,
            &mut r,
            serde_json::json!({
                "context":{"client_ip":"1.1.1.1","user_agent":"test","timestamp":1,"consecutive_failed_attempts":9},
                "history":{"known_ips":[],"known_user_agents":[]}
            }),
        );
        assert!(
            matches!(p.run(&mut r,&svc).await.unwrap(),Progress::Deny{node,..} if node=="policy")
        );
        assert!(
            svc.events
                .as_ref()
                .unwrap()
                .events
                .lock()
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn notification_distinguishes_simulation_from_sender_acceptance() {
    struct Adapter(bool);
    impl halo::bridge::Sender for Adapter {
        fn simulated(&self) -> bool {
            self.0
        }
        fn send<'a>(
            &'a self,
            phone: &'a str,
            code: &'a str,
            _: u64,
        ) -> halo::bridge::BoxFuture<'a> {
            Box::pin(async move {
                assert!(!phone.is_empty() && !code.is_empty());
                Ok(())
            })
        }
    }
    for simulated in [true, false] {
        let svc = defaults().sms(SmsSender::with(
            SmsConfig {
                enabled: true,
                ..Default::default()
            },
            Adapter(simulated),
        ));
        let p = Pipeline::new(
            "phone",
            vec![
                Node::input("phone", vec!["phone".into()]).edge(None::<String>, "issue"),
                Node::issue("issue", "sms").edge(None::<String>, "send"),
                Node::effect("send", "sms.send"),
            ],
        );
        let (mut r, _) = p.start(Context::default()).unwrap();
        submit(&p, &mut r, serde_json::json!({"phone":"13800138000"}));
        assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
        assert_eq!(r.context.data["send"]["simulated"], simulated);
        assert_eq!(r.context.data["send"]["sent"], !simulated);
    }
}

#[tokio::test]
async fn password_retry_after_present_keeps_account_and_forgets_old_password() {
    use halo::{Algorithm, Password};
    let mut svc = defaults();
    svc.users.as_mut().unwrap().user.password_hash =
        Some(Password::hash("test-password", Algorithm::Argon2id).unwrap());
    let p = Pipeline::new(
        "input",
        vec![
            Node::input("input", vec!["account".into(), "password".into()])
                .edge(None::<String>, "present"),
            Node::check("present", "present").edge(None::<String>, "again"),
            Node::check("again", "present").edge(None::<String>, "password"),
            Node::verify("password", "password")
                .retries(1)
                .edge(None::<String>, "audit"),
            Node::effect("audit", "audit"),
        ],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    submit(
        &p,
        &mut r,
        serde_json::json!({"account":"alice","password":"wrong-password"}),
    );
    assert!(
        matches!(p.run(&mut r,&svc).await.unwrap(),Progress::Retry{node,..} if node=="password")
    );
    let bytes = serde_json::to_vec(&r).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("wrong-password"));
    let mut r = p.restore(&bytes, 1).unwrap();
    assert!(
        matches!(p.run(&mut r,&svc).await.unwrap(),Progress::Need{fields,..} if fields==["password"])
    );
    submit(&p, &mut r, serde_json::json!({"password":"test-password"}));
    assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
    assert_eq!(r.context.identity.unwrap().subject, "user:7");
}

#[path = "pipeline_services/limits.rs"]
mod limits;

#[path = "pipeline_services/totp.rs"]
mod totp;
