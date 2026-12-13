use super::*;
use halo::bridge::{
    Method, Password, Runner, Scene,
    factor::basic::{code, password},
    pkg::totp::{Algorithm, Config},
    validator::verifier,
};
use serde_json::json;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn factor_results_distinguish_password_sms_email_and_totp() {
    let mut svc = defaults();
    svc.users.as_mut().unwrap().user.password_hash =
        Some(Password::hash("test-password", halo::Algorithm::Argon2id).unwrap());
    let phone = "13800138000";
    let email = "alice@example.com";
    let sms = Code::issue(
        svc.secrets.as_ref().unwrap(),
        &Code::scene_key(Scene::Login, phone),
        60,
        6,
    )
    .await
    .unwrap();
    let mail = Code::issue(
        svc.secrets.as_ref().unwrap(),
        &Code::scene_key(Scene::Login, email),
        60,
        6,
    )
    .await
    .unwrap();
    let now = halo::pkg::time::now() as u64;
    let otp = Totp::generate_code(&svc.factors.as_ref().unwrap().binding.secret, now).unwrap();
    for (result, method) in [
        (
            password::Account::result(svc.users.as_ref().unwrap(), "alice", "test-password").await,
            Method::Password,
        ),
        (
            password::Phone::result(svc.users.as_ref().unwrap(), phone, "test-password").await,
            Method::Password,
        ),
        (
            password::Email::result(svc.users.as_ref().unwrap(), email, "test-password").await,
            Method::Password,
        ),
        (
            code::Sms::result(
                svc.users.as_ref().unwrap(),
                svc.secrets.as_ref().unwrap(),
                phone,
                &sms,
            )
            .await,
            Method::Sms,
        ),
        (
            code::Email::result(
                svc.users.as_ref().unwrap(),
                svc.secrets.as_ref().unwrap(),
                email,
                &mail,
            )
            .await,
            Method::Email,
        ),
        (
            code::Totp::result(
                svc.users.as_ref().unwrap(),
                svc.factors.as_ref().unwrap(),
                "alice",
                &otp,
                now,
            )
            .await,
            Method::Totp,
        ),
    ] {
        let result = result.unwrap();
        assert_eq!(result.method, method);
        assert_eq!(result.identity.subject, "user:7");
    }
}

#[tokio::test]
async fn standalone_login_uses_the_stored_config_and_ignores_client_parameters() {
    let mut svc = defaults();
    let p = Pipeline::new("otp", vec![Node::verify("otp", "totp")]);
    let secret = svc.factors.as_ref().unwrap().binding.secret.clone();
    let now = halo::pkg::time::now() as u64;
    for config in [
        Config {
            algorithm: Algorithm::Sha256,
            digits: 8,
            period: 60,
        },
        Config {
            algorithm: Algorithm::Sha512,
            digits: 8,
            period: 45,
        },
    ] {
        svc.factors.as_mut().unwrap().binding.config = config;
        let code = Totp::generate_with(&secret, now, config).unwrap();
        let result = code::Totp::result(
            svc.users.as_ref().unwrap(),
            svc.factors.as_ref().unwrap(),
            "alice",
            &code,
            now,
        )
        .await
        .unwrap();
        assert_eq!(result.method, Method::Totp);
        let (mut r, _) = p.start(Context::default()).unwrap();
        submit(
            &p,
            &mut r,
            json!({"account":"alice","code":code,"algorithm":"SHA1","digits":6,"period":30,"timestamp":1}),
        );
        assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
        assert_eq!(r.context.identity.unwrap().subject, "user:7");

        let default_code = Totp::generate_code(&secret, now).unwrap();
        let (mut r, _) = p.start(Context::default()).unwrap();
        submit(
            &p,
            &mut r,
            json!({"account":"alice","code":default_code,"algorithm":"SHA1","digits":6,"period":30}),
        );
        assert!(matches!(
            p.run(&mut r, &svc).await.unwrap(),
            Progress::Deny {
                reason: Reason::InvalidCode,
                ..
            }
        ));
    }
}

#[tokio::test]
async fn password_then_totp_uses_the_original_binding_after_restore() {
    let mut svc = defaults();
    svc.users.as_mut().unwrap().user.password_hash =
        Some(Password::hash("test-password", halo::Algorithm::Argon2id).unwrap());
    let config = Config {
        algorithm: Algorithm::Sha512,
        digits: 8,
        period: 60,
    };
    svc.factors.as_mut().unwrap().binding.config = config;
    let p = Pipeline::new(
        "password",
        vec![
            Node::verify("password", "password").edge(None::<String>, "input"),
            Node::input("input", vec!["code".into()]).edge(None::<String>, "otp"),
            Node::verify("otp", "totp"),
        ],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    submit(
        &p,
        &mut r,
        json!({"account":"alice","password":"test-password"}),
    );
    assert!(
        matches!(p.run(&mut r,&svc).await.unwrap(),Progress::Need{fields,..} if fields == ["code"])
    );
    let saved = serde_json::to_vec(&r).unwrap();
    assert!(
        !String::from_utf8_lossy(&saved).contains(&svc.factors.as_ref().unwrap().binding.secret)
    );
    let mut r = p.restore(&saved, halo::pkg::time::now()).unwrap();
    let code = Totp::generate_with(
        &svc.factors.as_ref().unwrap().binding.secret,
        halo::pkg::time::now() as u64,
        config,
    )
    .unwrap();
    submit(&p, &mut r, json!({"code":code}));
    assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
    assert_eq!(r.context.identity.unwrap().subject, "user:7");
    let verified: Vec<_> = r
        .context
        .evidence
        .iter()
        .filter(|e| e.data["authenticated"] == true)
        .map(|e| e.node.as_str())
        .collect();
    assert_eq!(verified, ["password", "otp"]);
}

#[tokio::test]
async fn totp_window_is_independent_of_limits_and_applies_to_both_login_paths() {
    // 固定在首个时间周期，避免测试在换码瞬间产生误判。
    let config = Config {
        algorithm: Algorithm::Sha256,
        digits: 8,
        period: 1u64 << 32,
    };
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
    let next = Totp::generate_with(secret, config.period, config).unwrap();
    let p = Pipeline::new(
        "otp",
        vec![Node::verify("otp", "totp").args(json!({"limit":2,"window":60}))],
    );
    for strict in [false, true] {
        let mut base = defaults();
        base.factors.as_mut().unwrap().binding = TotpBinding {
            secret: secret.into(),
            enabled: true,
            config,
        };
        if strict {
            base = base.totp(verifier::Totp::default().window(0));
        }
        let svc = base.limits(Failures::default());
        for confirmed in [false, true] {
            let (mut r, _) = p
                .start(Context {
                    identity: confirmed.then(|| user().identity()),
                    ..Default::default()
                })
                .unwrap();
            let mut input = json!({"code":next,"window":10,"timestamp":config.period});
            if !confirmed {
                input["account"] = json!("alice");
            }
            submit(&p, &mut r, input);
            let expected = if strict {
                Progress::Deny {
                    node: "otp".into(),
                    reason: Reason::InvalidCode,
                }
            } else {
                Progress::Done
            };
            assert_eq!(p.run(&mut r, &svc).await.unwrap(), expected);
        }
        assert_eq!(
            svc.limits.as_ref().unwrap().0.load(Ordering::Relaxed),
            if strict { 2 } else { 0 }
        );
    }
}

#[tokio::test]
async fn disabled_binding_or_bad_parameters_cannot_authenticate() {
    let mut svc = defaults().limits(Failures::default());
    let p = Pipeline::new(
        "otp",
        vec![Node::verify("otp", "totp").args(json!({"limit":2,"window":60}))],
    );
    let code = Totp::generate_code(
        &svc.factors.as_ref().unwrap().binding.secret,
        halo::pkg::time::now() as u64,
    )
    .unwrap();
    svc.factors.as_mut().unwrap().binding.enabled = false;
    let (mut r, _) = p.start(Context::default()).unwrap();
    submit(&p, &mut r, json!({"account":"alice","code":code}));
    assert!(matches!(
        p.run(&mut r, &svc).await.unwrap(),
        Progress::Deny {
            reason: Reason::InvalidCode,
            ..
        }
    ));
    assert!(r.context.identity.is_none());
    svc.factors.as_mut().unwrap().binding.enabled = true;
    svc.factors.as_mut().unwrap().binding.config.period = 0;
    let (mut r, _) = p.start(Context::default()).unwrap();
    submit(&p, &mut r, json!({"account":"alice","code":code}));
    assert!(p.run(&mut r, &svc).await.is_err());
    assert_eq!(svc.limits.as_ref().unwrap().0.load(Ordering::Relaxed), 1);
    let invalid = svc.totp(verifier::Totp::default().window(11));
    assert!(!invalid.supports(&Node::verify("otp", "totp")));
    assert!(invalid.supports(&Node::verify("pwd", "password")));
}

#[tokio::test]
async fn totp_can_start_a_flow_and_sms_can_finish_it() {
    let svc = defaults();
    let p = Pipeline::new(
        "otp",
        vec![
            Node::verify("otp", "totp").edge(None::<String>, "phone"),
            Node::input("phone", vec!["phone".into(), "code".into()]).edge(None::<String>, "sms"),
            Node::verify("sms", "sms"),
        ],
    );
    let (mut r, _) = p.start(Context::default()).unwrap();
    let otp = Totp::generate_code(
        &svc.factors.as_ref().unwrap().binding.secret,
        halo::pkg::time::now() as u64,
    )
    .unwrap();
    submit(&p, &mut r, json!({"account":"alice","code":otp}));
    assert!(matches!(p.run(&mut r,&svc).await.unwrap(),Progress::Need{node,..} if node=="phone"));
    assert_eq!(r.context.identity.as_ref().unwrap().subject, "user:7");
    let phone = "13800138000";
    let sms = Code::issue(
        svc.secrets.as_ref().unwrap(),
        &Code::scene_key(Scene::Login, phone),
        60,
        6,
    )
    .await
    .unwrap();
    submit(&p, &mut r, json!({"phone":phone,"code":sms}));
    assert_eq!(p.run(&mut r, &svc).await.unwrap(), Progress::Done);
    let verified: Vec<_> = r
        .context
        .evidence
        .iter()
        .filter(|e| e.data["authenticated"] == true)
        .map(|e| e.node.as_str())
        .collect();
    assert_eq!(verified, ["otp", "sms"]);
}
