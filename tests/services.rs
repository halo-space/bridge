//! 从外部调用方验证最小依赖组合。此文件不能依赖 full。
use halo::bridge::*;
use serde_json::json;

struct Accounts;

impl Users for Accounts {
    async fn find_by_username(&self, name: &str) -> Result<Option<User>> {
        Ok((name == "alice").then(|| User {
            subject: "7".into(),
            username: name.into(),
            email: Some("alice@example.org".into()),
            phone: Some("13800138000".into()),
            password_hash: Some("test-hash".into()),
            password_algorithm: Some(99),
            is_active: true,
        }))
    }
    async fn find_by_email(&self, email: &str) -> Result<Option<User>> {
        Ok(self
            .find_by_username("alice")
            .await?
            .filter(|u| u.email.as_deref() == Some(email)))
    }
    async fn find_by_phone(&self, phone: &str) -> Result<Option<User>> {
        Ok(self
            .find_by_username("alice")
            .await?
            .filter(|u| u.phone.as_deref() == Some(phone)))
    }
}

// 仅验证内置节点是否确实调用了注入的算法。
struct TestCodec;
impl Codec for TestCodec {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Custom(99)
    }
    fn hash(&self, _: &str) -> Result<String> {
        unreachable!()
    }
    fn verify(&self, password: &str, encoded: &str) -> Result<bool> {
        Ok(password == "valid" && encoded == "test-hash")
    }
}

#[tokio::test]
async fn password_only_uses_the_injected_codecs_for_every_identifier() {
    let services = Services::new()
        .codecs(Codecs::new().with(TestCodec))
        .users(Accounts);
    for (method, key, value) in [
        ("password", "account", "alice"),
        ("account.password", "account", "alice"),
        ("email.password", "email", "alice@example.org"),
        ("phone.password", "phone", "13800138000"),
    ] {
        let cards = Cards::new().add(Op::Verify, method);
        let pipeline = Pipeline::new("login", vec![Node::verify("login", method)]);
        cards.run(&pipeline, &services).unwrap();
        for password in ["valid", "invalid"] {
            let (mut run, _) = pipeline.start(Context::default()).unwrap();
            pipeline
                .resume(
                    &mut run,
                    Event::Input {
                        node: "login".into(),
                        data: json!({(key): value, "password": password}),
                        at: 1,
                    },
                )
                .unwrap();
            let result = pipeline.run(&mut run, &services).await.unwrap();
            if password == "valid" {
                assert_eq!(result, Progress::Done);
                assert_eq!(run.context.identity.unwrap().subject, "7");
            } else {
                assert!(matches!(
                    result,
                    Progress::Deny {
                        reason: Reason::InvalidCredentials,
                        ..
                    }
                ));
            }
        }
    }
}

#[tokio::test]
async fn missing_dependencies_are_reported_together_and_checked_again_at_runtime() {
    let services = Services::new();
    let cards = Cards::new()
        .add(Op::Issue, "sms")
        .add(Op::Effect, "sms.send")
        .add(Op::Verify, "sms");
    let issue = Node::issue("create", "sms").edge(None::<String>, "deliver");
    let pipeline = Pipeline::new(
        "create",
        vec![
            issue.clone(),
            Node::effect("deliver", "sms.send").edge(None::<String>, "login"),
            Node::verify("login", "sms"),
        ],
    );
    let message = cards.run(&pipeline, &services).unwrap_err().to_string();
    for detail in [
        "create",
        "deliver",
        "sms.send",
        "SmsSender",
        "Secrets",
        "login",
        "Users",
    ] {
        assert!(message.contains(detail), "{message}");
    }
    let err = services.run(&issue, &Context::default()).await.unwrap_err();
    assert!(err.to_string().contains("Secrets"));
    let (mut run, _) = pipeline.start(Context::default()).unwrap();
    assert!(
        pipeline
            .run(&mut run, &services)
            .await
            .unwrap_err()
            .to_string()
            .contains("Secrets")
    );
}

#[test]
fn explicit_limits_cannot_be_ignored() {
    let node = Node::verify("pwd", "password").args(json!({"limit":3,"window":30}));
    let p = Pipeline::new("pwd", vec![node.clone()]);
    let cards = Cards::new().add(Op::Verify, "password");
    let services = Services::new().users(Accounts);
    assert!(!services.supports(&node));
    assert!(
        cards
            .run(&p, &services)
            .unwrap_err()
            .to_string()
            .contains("Limits")
    );
    assert!(!services.limits(Noop).supports(&node));
}

struct Bindings(String);
impl Factors for Bindings {
    async fn find_totp(&self, identity: &Identity) -> Result<Option<TotpBinding>> {
        assert_eq!(identity.subject, "7");
        Ok(Some(TotpBinding {
            enabled: true,
            secret: self.0.clone(),
            config: Default::default(),
        }))
    }
}

#[tokio::test]
async fn totp_distinguishes_account_lookup_from_an_existing_identity() {
    let secret = validator::issuer::Totp::secret();
    let services = Services::new().factors(Bindings(secret.clone()));
    let mut node = Node::verify("otp", "totp");
    node.input.insert("code".into(), Field::new("string", true));
    let cards = Cards::new().add(Op::Verify, "totp");
    let pipeline = Pipeline::new("otp", vec![node.clone()]);
    let context = Context {
        identity: Some(Identity::new("company", "7")),
        ..Default::default()
    };
    cards.run_with(&pipeline, &services, &context).unwrap();
    let (mut run, _) = pipeline.start(context).unwrap();
    let code = Totp::generate_code(&secret, pkg::time::now() as u64).unwrap();
    pipeline
        .resume(
            &mut run,
            Event::Input {
                node: "otp".into(),
                data: json!({"code":code}),
                at: 1,
            },
        )
        .unwrap();
    assert_eq!(
        pipeline.run(&mut run, &services).await.unwrap(),
        Progress::Done
    );
    assert_eq!(run.context.identity.unwrap().provider, "company");

    // 手工构造的节点没有声明账号时，执行阶段按身份和实际输入再次核对。
    let input = Context {
        data: [("otp".into(), json!({"account":"alice","code":code}))]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    assert!(
        matches!(services.run(&Node::verify("otp","totp"),&input).await,Err(Error::Missing(s)) if s.contains("Users"))
    );
    node.input
        .insert("account".into(), Field::new("string", false));
    let login = Pipeline::new("otp", vec![node.clone()]);
    assert!(matches!(cards.run(&login,&services),Err(Error::Missing(s)) if s.contains("Users")));
    let services = services.users(Accounts);
    cards.run(&login, &services).unwrap();
    assert!(
        matches!(services.run(&node,&input).await.unwrap(),Output::Pass{identity:Some(id),..} if id.subject=="7")
    );
}

#[test]
fn builtins_require_only_their_own_stores_and_features() {
    let empty = Services::new();
    for node in [
        Node::check("c", "present"),
        Node::check("c", "identity"),
        Node::check("c", "deny"),
    ] {
        assert!(empty.supports(&node));
    }
    for (node, names) in [
        (Node::check("score", "risk"), vec!["RiskEngine"]),
        (Node::effect("log", "audit"), vec!["Events"]),
        (
            Node::verify("key", "passkey"),
            vec!["Passkeys", "Secrets", "verifier::Passkey"],
        ),
        (
            Node::issue("request", "passkey"),
            vec!["Passkeys", "issuer::Passkey"],
        ),
        (Node::issue("device", "device"), vec!["Devices", "Secrets"]),
        (Node::verify("device", "device"), vec!["Devices", "Secrets"]),
        (Node::verify("otp", "totp"), vec!["Factors"]),
        (Node::verify("phone", "sms"), vec!["Users", "Secrets"]),
        (
            Node::effect("deliver", "email.send"),
            vec!["SmtpSender", "Secrets"],
        ),
    ] {
        let err = empty.validate(&node).unwrap_err().to_string();
        for name in names {
            assert!(err.contains(name), "{err}");
        }
    }
    assert!(!empty.supports(&Node::verify("x", "unknown")));
}

#[test]
fn custom_runner_does_not_need_the_replaced_builtin_dependencies() {
    struct Company;
    impl Runner for Company {
        fn supports(&self, node: &Node) -> bool {
            matches!(&node.kind,Kind::Verify(code) if code=="password")
        }
        async fn run(&self, _: &Node, _: &Context) -> Result<Output> {
            unreachable!()
        }
    }
    let runner = Fallback::new(Company, Services::new());
    let cards = Cards::new()
        .add(Op::Verify, "password")
        .add(Op::Effect, "audit");
    let pwd = Node::verify("pwd", "password");
    cards
        .run(&Pipeline::new("pwd", vec![pwd.clone()]), &runner)
        .unwrap();
    let both = Pipeline::new(
        "pwd",
        vec![
            pwd.edge(None::<String>, "log"),
            Node::effect("log", "audit"),
        ],
    );
    assert!(
        matches!(cards.run(&both,&runner),Err(Error::Missing(s)) if s.contains("Events") && !s.contains("Users"))
    );
}

#[derive(Default)]
struct Memory(std::sync::Mutex<std::collections::HashMap<String, String>>);
impl Secrets for Memory {
    async fn set(&self, k: &str, v: &str, _: u64) -> Result<()> {
        self.0.lock().unwrap().insert(k.into(), v.into());
        Ok(())
    }
    async fn get(&self, k: &str) -> Result<Option<String>> {
        Ok(self.0.lock().unwrap().get(k).cloned())
    }
    async fn take(&self, k: &str) -> Result<Option<String>> {
        Ok(self.0.lock().unwrap().remove(k))
    }
    async fn take_if(&self, k: &str, v: &str) -> Result<bool> {
        let mut values = self.0.lock().unwrap();
        if values.get(k).map(String::as_str) != Some(v) {
            return Ok(false);
        }
        values.remove(k);
        Ok(true)
    }
    async fn del(&self, k: &str) -> Result<()> {
        self.0.lock().unwrap().remove(k);
        Ok(())
    }
}
#[tokio::test]
async fn issuing_and_consuming_codes_does_not_require_a_delivery_feature() {
    for (method, key, target) in [
        ("sms", "phone", "13800138000"),
        ("email", "email", "alice@example.org"),
    ] {
        let issuer = Services::new().secrets(Memory::default());
        assert!(issuer.supports(&Node::issue("i", "captcha.image")));
        assert!(issuer.supports(&Node::verify("v", "captcha")));
        let ctx = Context {
            data: [("i".into(), json!({(key):target}))].into_iter().collect(),
            ..Default::default()
        };
        let Output::Pass { data, .. } = issuer.run(&Node::issue("i", method), &ctx).await.unwrap()
        else {
            panic!()
        };
        let code = issuer
            .secrets
            .as_ref()
            .unwrap()
            .get(data["code_key"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        let services = issuer.users(Accounts);
        let ctx = Context {
            data: [("v".into(), json!({(key):target,"code":code}))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let node = Node::verify("v", method);
        assert!(matches!(
            services.run(&node, &ctx).await.unwrap(),
            Output::Pass {
                identity: Some(_),
                ..
            }
        ));
        assert!(matches!(
            services.run(&node, &ctx).await.unwrap(),
            Output::Fail {
                reason: Reason::InvalidCode,
                ..
            }
        ));
    }
}

#[cfg(any(feature = "sms", feature = "mail"))]
#[path = "services/channels.rs"]
mod channels;

#[tokio::test]
async fn a_rule_without_a_real_limiter_cannot_write_a_code() {
    let services = Services::new().secrets(Memory::default()).limits(Noop);
    let issue = Node::issue("create", "sms").args(json!({"limit":1,"window":60}));
    let ctx = Context {
        data: [("create".into(), json!({"phone":"13800138000"}))]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    assert!(
        matches!(services.run(&issue,&ctx).await,Err(Error::Missing(s)) if s.contains("Limits"))
    );
    assert!(services.secrets.unwrap().0.lock().unwrap().is_empty());
}

#[test]
fn compiled_config_validates_only_used_capabilities_and_all_missing_dependencies() {
    let cards = Cards::new()
        .field(Op::Verify, "password", "account", "string", false)
        .field(Op::Verify, "password", "password", "string", true)
        .field(Op::Verify, "totp", "account", "string", false)
        .field(Op::Verify, "totp", "code", "string", true)
        .add(Op::Effect, "audit");
    let login: PipelineConfig = serde_json::from_value(json!({
        "start":"login","nodes":[{"id":"login","type":"verify","code":"password"}]
    }))
    .unwrap();
    let p = login.compile_with(&cards).unwrap();
    cards.run(&p, &Services::new().users(Accounts)).unwrap();

    let with_audit: PipelineConfig = serde_json::from_value(json!({
        "start":"login","nodes":[
            {"id":"login","type":"verify","code":"totp","edges":[{"to":"log"}]},
            {"id":"log","type":"effect","code":"audit"}
        ]
    }))
    .unwrap();
    let p = with_audit.compile_with(&cards).unwrap();
    let Error::Missing(details) = cards.run(&p, &Services::new()).unwrap_err() else {
        panic!()
    };
    let mut lines = details.lines();
    assert!(lines.any(|s| s.contains("log") && s.contains("Events")));
    assert!(
        details
            .lines()
            .any(|s| s.contains("login") && s.contains("Users") && s.contains("Factors"))
    );
    assert_eq!(details.lines().count(), 2);
}

#[cfg(feature = "passkey")]
#[tokio::test]
async fn creating_registration_options_does_not_require_a_passkey_store() {
    let issuer =
        validator::issuer::Passkey::new("example.org", "https://example.org", "Example").unwrap();
    let svc = Services::new().passkey_issue(issuer);
    let mut node = Node::issue("register", "passkey");
    for key in ["subject", "name", "display_name"] {
        node.input.insert(key.into(), Field::new("string", false));
    }
    svc.validate(&node).unwrap();
    let ctx = Context {
        identity: Some(Identity::new("github", "user:7")),
        data: [(
            "register".into(),
            json!({"subject":"user:7","name":"alice","display_name":"Alice"}),
        )]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    assert!(
        matches!(svc.run(&node,&ctx).await.unwrap(),Output::Pass{data,..} if data["mode"]=="register")
    );
    assert!(
        matches!(svc.validate(&Node::issue("authenticate","passkey")),Err(Error::Missing(s)) if s.contains("Passkeys"))
    );
    assert!(
        matches!(svc.validate(&Node::verify("authenticate","passkey")),Err(Error::Missing(s)) if s.contains("verifier::Passkey"))
    );
}

#[test]
fn totp_entry_without_account_needs_an_existing_identity() {
    let cards = Cards::new().field(Op::Verify, "totp", "code", "string", true);
    let cfg: PipelineConfig = serde_json::from_value(
        json!({"start":"login","nodes":[{"id":"login","type":"verify","code":"totp"}]}),
    )
    .unwrap();
    let p = cfg.compile_with(&cards).unwrap();
    let svc = Services::new().factors(Bindings(String::new()));
    assert!(matches!(cards.run(&p,&svc),Err(Error::Missing(s)) if s.contains("account")));
    assert!(cards.run(&p, &svc.users(Accounts)).is_err());
}

#[test]
fn totp_after_an_input_form_still_requires_a_login_contract() {
    let cards =
        Cards::new()
            .add(Op::Input, "form")
            .field(Op::Verify, "totp", "code", "string", true);
    let cfg: PipelineConfig = serde_json::from_value(json!({"start":"form","nodes":[
        {"id":"form","type":"input","code":"form","edges":[{"to":"otp"}]},
        {"id":"otp","type":"verify","code":"totp"}
    ]}))
    .unwrap();
    let p = cfg.compile_with(&cards).unwrap();
    let svc = Services::new().factors(Bindings(String::new()));
    assert!(cards.run(&p, &svc).is_err());
    let context = Context {
        identity: Some(Identity::new("company", "7")),
        ..Default::default()
    };
    cards.run_with(&p, &svc, &context).unwrap();
}

#[tokio::test]
async fn directory_outage_preserves_the_original_code_until_it_can_be_consumed() {
    struct Outage;
    impl Users for Outage {
        async fn find_by_username(&self, _: &str) -> Result<Option<User>> {
            unreachable!()
        }
        async fn find_by_email(&self, _: &str) -> Result<Option<User>> {
            Err(Error::StoreError("offline".into()))
        }
        async fn find_by_phone(&self, _: &str) -> Result<Option<User>> {
            Err(Error::StoreError("offline".into()))
        }
    }
    for (kind, field, target) in [
        ("sms", "phone", "13800138000"),
        ("email", "email", "alice@example.org"),
    ] {
        let svc = Services::new().secrets(Memory::default()).users(Outage);
        let key = validator::issuer::Code::scene_key(Scene::Login, target);
        let store = svc.secrets.as_ref().unwrap();
        let code = validator::issuer::Code::issue(store, &key, 120, 6)
            .await
            .unwrap();
        let p = Pipeline::new("v", vec![Node::verify("v", kind).retries(1)]);
        let (mut r, _) = p.start(Context::default()).unwrap();
        let submit = || Event::Input {
            node: "v".into(),
            data: json!({(field):target,"code":code}),
            at: 1,
        };
        p.resume(&mut r, submit()).unwrap();
        assert!(matches!(
            p.run(&mut r, &svc).await.unwrap(),
            Progress::Retry {
                reason: Reason::Unavailable,
                ..
            }
        ));
        assert_eq!(store.get(&key).await.unwrap().as_ref(), Some(&code));
        let svc = svc.users(Accounts);
        p.resume(&mut r, submit()).unwrap();
        assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
        assert!(svc.secrets.unwrap().get(&key).await.unwrap().is_none());
    }
}
