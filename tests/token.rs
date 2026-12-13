//! Token 来源不依赖社交登录 SDK，也不参与应用主体的生成。
use halo::bridge::{Error, Identity, User, token::Token};
use serde_json::{Map, json};

const SECRET: &str = "test-key-for-token-source-round-trip";

fn token() -> Token {
    Token::new(SECRET, "halo", 60, 600)
}

#[test]
fn default_omits_provider_even_for_an_external_identity() {
    let service = token();
    let identity = Identity::new("github", "app:42");
    let (access, refresh) = service.issue_identity("web", &identity, None).unwrap();
    let id = service
        .issue_id_identity("web".into(), &identity, None, None)
        .unwrap();
    let single = service.issue_access("web", &identity, None).unwrap();
    let reader = service.with_provider();
    for claims in [
        reader.verify_access("web", &access).unwrap(),
        reader.verify_access("web", &single).unwrap(),
        reader.verify_refresh("web", &refresh).unwrap(),
        reader.verify_id("web", &id, None).unwrap(),
    ] {
        assert_eq!(claims.sub, "app:42");
        assert!(claims.provider.is_none());
        assert!(
            serde_json::to_value(claims)
                .unwrap()
                .get("provider")
                .is_none()
        );
    }
}

#[test]
fn provider_round_trips_without_rewriting_subject_or_issuer() {
    let issuer = token().with_provider();
    let verifier = token();
    // 应用可以给两个来源分配不同的主体，也可以明确选择同一个主体。
    for (provider, subject) in [
        ("github", "app:7"),
        ("wechat", "app:8"),
        ("wechat", "app:7"),
        ("https://login.example.org/engineering", "app:7"),
    ] {
        let identity = Identity::new(provider, subject).name("Alice");
        let custom = Map::from_iter([("department".into(), json!("ops"))]);
        let (access, refresh) = issuer
            .issue_identity_with_claims("web", &identity, Some("openid".into()), Some(custom))
            .unwrap();
        let single = issuer.issue_access("web", &identity, None).unwrap();
        let id = issuer
            .issue_id_identity("web".into(), &identity, Some("n".into()), None)
            .unwrap();
        let claims = verifier.verify_refresh("web", &refresh).unwrap();
        assert_eq!(claims.custom["department"], "ops");
        let next_id = issuer.issue_id_claims("web".into(), &claims).unwrap();
        for claims in [
            verifier.verify_access("web", &access).unwrap(),
            verifier.verify_access("web", &single).unwrap(),
            claims,
            verifier.verify_id("web", &id, Some("n")).unwrap(),
            verifier.verify_id("web", &next_id, None).unwrap(),
        ] {
            assert_eq!(claims.provider.as_deref(), Some(provider));
            assert_eq!(claims.sub, subject);
            assert_eq!(claims.iss, "halo");
            assert_eq!(claims.username, "Alice");
            assert!(!claims.custom.contains_key("provider"));
        }
    }
}

#[test]
fn local_user_uses_the_source_from_user_identity() {
    let user = User {
        subject: "u:1".into(),
        username: "alice".into(),
        email: None,
        phone: None,
        password_hash: None,
        password_algorithm: None,
        is_active: true,
    };
    let issuer = token().with_provider();
    let (access, refresh) = issuer.issue("web", &user).unwrap();
    let id = issuer.issue_id_token("web".into(), &user, None).unwrap();
    for claims in [
        issuer.verify_access("web", &access).unwrap(),
        issuer.verify_refresh("web", &refresh).unwrap(),
        issuer.verify_id("web", &id, None).unwrap(),
    ] {
        assert_eq!(claims.provider.as_deref(), Some("local"));
        assert_eq!(claims.sub, "u:1");
    }
}

#[test]
fn custom_claims_cannot_inject_or_replace_provider() {
    let identity = Identity::new("github", "app:7");
    for issuer in [token(), token().with_provider()] {
        for value in [json!("wechat"), json!(null), json!({"code":"fake"})] {
            let custom = Map::from_iter([("provider".into(), value)]);
            assert!(matches!(
                issuer.issue_identity_with_claims("web", &identity, None, Some(custom)),
                Err(Error::TokenError(detail)) if detail.contains("provider")
            ));
        }
    }
}

#[test]
fn explicit_provider_requires_a_non_blank_source() {
    let identity = Identity::new("  ", "app:7");
    assert!(token().issue_access("web", &identity, None).is_ok());
    let issuer = token().with_provider();
    assert!(issuer.issue_access("web", &identity, None).is_err());
    assert!(issuer.issue_identity("web", &identity, None).is_err());
    assert!(
        issuer
            .issue_id_identity("web".into(), &identity, None, None)
            .is_err()
    );
}

#[test]
fn same_external_id_does_not_decide_the_application_subject() {
    let issuer = token().with_provider();
    for (source, app_sub) in [("github", "app:1"), ("wechat", "app:2")] {
        let external = Identity::new(source, "42");
        let application = Identity::new(&external.provider, app_sub);
        // 无论应用选择哪种主体，签发时都应原样保留。
        for identity in [&external, &application] {
            let access = issuer.issue_access("web", identity, None).unwrap();
            let claims = issuer.verify_access("web", &access).unwrap();
            assert_eq!(claims.sub, identity.subject);
            assert_eq!(claims.provider.as_deref(), Some(source));
        }
        assert_eq!(external.subject, "42");
    }
}

#[test]
fn reads_existing_signed_strings_and_rejects_malformed_sources() {
    use jsonwebtoken::{EncodingKey, Header, encode};

    // 模拟升级前由同一签发方写入的自定义字段，检验实际 JWT 的读取行为。
    let issuer = token();
    let identity = Identity::new("github", "app:7");
    let access = issuer.issue_access("web", &identity, None).unwrap();
    let mut payload = serde_json::to_value(issuer.verify_access("web", &access).unwrap()).unwrap();
    let key = EncodingKey::from_secret(SECRET.as_bytes());
    for value in [json!("github"), json!(" "), json!(42), json!(["github"])] {
        payload["provider"] = value;
        let signed = encode(&Header::default(), &payload, &key).unwrap();
        let verified = issuer.verify_access("web", &signed);
        if payload["provider"] == "github" {
            let claims = verified.unwrap();
            assert_eq!(claims.provider.as_deref(), Some("github"));
            assert!(!claims.custom.contains_key("provider"));
        } else {
            assert!(verified.is_err());
        }
    }
}
