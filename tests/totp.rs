use halo::bridge::{
    AuthResult, Identity, Method, Totp, TotpBinding,
    pkg::totp::{Algorithm, Config},
    validator::{issuer, verifier},
};
use serde_json::json;
use std::collections::BTreeMap;
use url::Url;

// RFC 6238 附录 B 的公开测试密钥，仅用于核对算法结果。
const SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const SHA512: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

#[test]
fn methods_describe_the_verification_without_a_fixed_position() {
    for (method, name) in [
        (Method::Password, "password"),
        (Method::Sms, "sms"),
        (Method::Email, "email"),
        (Method::Totp, "totp"),
    ] {
        let result = AuthResult::new(Identity::new("local", "7"), method);
        let data = serde_json::to_value(&result).unwrap();
        assert_eq!(
            data,
            json!({"identity": result.identity, "method": name, "at": result.at})
        );
        assert_eq!(
            serde_json::from_value::<AuthResult>(data).unwrap().method,
            method
        );
    }
    assert!(serde_json::from_str::<Method>(r#""code""#).is_err());
}

#[test]
fn rfc_6238_vectors_cover_every_algorithm_and_leading_zeroes() {
    let verifier = verifier::Totp::default().window(0);
    for (algorithm, secret, first, second) in [
        (Algorithm::Sha1, SHA1, "94287082", "07081804"),
        (Algorithm::Sha256, SHA256, "46119246", "68084774"),
        (Algorithm::Sha512, SHA512, "90693936", "25091201"),
    ] {
        let config = Config {
            algorithm,
            digits: 8,
            period: 30,
        };
        for (time, expected) in [(59, first), (1_111_111_109, second)] {
            assert_eq!(Totp::generate_with(secret, time, config).unwrap(), expected);
            assert!(verifier.check(secret, expected, time, config).unwrap());
        }
    }
}

#[test]
fn enrollment_generation_and_verification_share_the_binding() {
    for (algorithm, label, secret, digits, period) in [
        (Algorithm::Sha1, "SHA1", SHA1, 6, 30),
        (Algorithm::Sha256, "SHA256", SHA256, 8, 60),
        (Algorithm::Sha512, "SHA512", SHA512, 8, 45),
    ] {
        let config = Config {
            algorithm,
            digits,
            period,
        };
        let uri = issuer::Totp::uri("Halo & Co", "a/b?digits=6#x", secret, config).unwrap();
        let url = Url::parse(&uri).unwrap();
        assert_eq!(url.scheme(), "otpauth");
        assert_eq!(url.host_str(), Some("totp"));
        assert_eq!(url.path_segments().unwrap().count(), 1);
        assert!(url.fragment().is_none());
        let args = url.query_pairs().collect::<BTreeMap<_, _>>();
        assert_eq!(args.len(), 5);
        assert_eq!(args["secret"], secret);
        assert_eq!(args["issuer"], "Halo & Co");
        assert_eq!(args["algorithm"], label);
        assert_eq!(args["digits"], digits.to_string());
        assert_eq!(args["period"], period.to_string());
        assert!(!uri.contains("window"));
        assert!(
            issuer::Totp::qr(&uri)
                .unwrap()
                .starts_with("data:image/svg+xml;base64,")
        );
        let code = Totp::generate_with(secret, 59, config).unwrap();
        assert_eq!(code.len(), digits as usize);
        assert!(
            verifier::Totp::default()
                .window(0)
                .check(secret, &code, 59, config)
                .unwrap()
        );
    }
}

#[test]
fn binding_serializes_parameters_but_never_the_secret_or_window() {
    let config = Config {
        algorithm: Algorithm::Sha512,
        digits: 8,
        period: 60,
    };
    let binding = TotpBinding {
        secret: SHA512.into(),
        enabled: true,
        config,
    };
    let mut data = serde_json::to_value(binding).unwrap();
    assert_eq!(
        data,
        json!({"enabled":true, "config":{"algorithm":"SHA512","digits":8,"period":60}})
    );
    data["secret"] = json!(SHA512);
    // 旧绑定需由应用明确补齐原始参数，不能静默丢弃已有的自定义配置。
    assert!(
        serde_json::from_value::<TotpBinding>(json!({"secret":SHA512, "enabled":true})).is_err()
    );
    let restored: TotpBinding = serde_json::from_value(data).unwrap();
    assert_eq!(restored.config, config);
    assert_eq!(restored.secret, SHA512);
    assert!(
        serde_json::from_value::<Config>(
            json!({"algorithm":"SHA512","digits":8,"period":60,"window":1})
        )
        .is_err()
    );
}

#[test]
fn window_counts_periods_and_handles_time_boundaries() {
    let config = Config {
        algorithm: Algorithm::Sha256,
        digits: 8,
        period: 60,
    };
    let strict = verifier::Totp::default().window(0);
    let usual = verifier::Totp::default();
    let wide = verifier::Totp::default().window(2);
    let code = Totp::generate_with(SHA256, 120, config).unwrap();
    for time in [0, 59, 60, 119, 120, 179, 180, 239, 240, 299, 300] {
        let distance = (time / 60u64).abs_diff(2);
        assert_eq!(
            strict.check(SHA256, &code, time, config).unwrap(),
            distance == 0
        );
        assert_eq!(
            usual.check(SHA256, &code, time, config).unwrap(),
            distance <= 1
        );
        assert_eq!(
            wide.check(SHA256, &code, time, config).unwrap(),
            distance <= 2
        );
    }
    for time in [0, u64::MAX] {
        let code = Totp::generate_with(SHA256, time, config).unwrap();
        assert!(usual.check(SHA256, &code, time, config).unwrap());
    }
}

#[test]
fn bad_binding_parameters_cannot_fall_back_to_defaults() {
    let verifier = verifier::Totp::default();
    for config in [
        Config {
            digits: 5,
            ..Default::default()
        },
        Config {
            digits: 9,
            ..Default::default()
        },
        Config {
            period: 0,
            ..Default::default()
        },
    ] {
        assert!(issuer::Totp::uri("Halo", "alice", SHA1, config).is_err());
        assert!(Totp::generate_with(SHA1, 0, config).is_err());
        assert!(verifier.check(SHA1, "123456", 0, config).is_err());
    }
    for (issuer, account) in [
        ("", "alice"),
        ("Halo", " "),
        ("A:B", "alice"),
        ("Halo", "x:y"),
    ] {
        assert!(issuer::Totp::uri(issuer, account, SHA1, Config::default()).is_err());
    }
    for secret in ["", "- =", "A", "!invalid"] {
        assert!(issuer::Totp::uri("Halo", "alice", secret, Config::default()).is_err());
        assert!(Totp::generate_code(secret, 0).is_err());
        assert!(
            verifier
                .check(secret, "123456", 0, Config::default())
                .is_err()
        );
    }
    assert!(
        verifier
            .window(11)
            .check(SHA1, "123456", 0, Config::default())
            .is_err()
    );
}
