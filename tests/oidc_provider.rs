#[path = "providers/server.rs"]
mod server;

use halo::bridge::{
    Rsa,
    factor::oidc::{Config, Discovery, Provider},
    token::JwksResponse,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use server::{Server, client};
use std::sync::LazyLock;

static KEY: LazyLock<Rsa> = LazyLock::new(|| Rsa::new().unwrap());
const CALLBACK: &str = "https://app/callback";

fn provider(server: &Server) -> Provider {
    Provider::new(Config {
        issuer: server.url.clone(),
        client_id: "client".into(),
        client_secret: "secret".into(),
        scope: Some("openid profile email".into()),
        authorization_endpoint: None,
        token_endpoint: None,
        discovery_endpoint: Some(format!("{}/discovery", server.url)),
        jwks_endpoint: None,
    })
    .client(client())
}

fn keys(kid: &str) -> JwksResponse {
    JwksResponse::from_rsa_pem(KEY.public_pem(), kid).unwrap()
}

fn discovery(server: &Server, kid: &str) -> Discovery {
    Discovery {
        issuer: server.url.clone(),
        authorization_endpoint: format!("{}/login", server.url),
        token_endpoint: format!("{}/token", server.url),
        jwks_uri: format!("{}/jwks", server.url),
        jwks: keys(kid),
    }
}

fn signed(server: &Server, kid: &str) -> String {
    let now = halo::pkg::time::now();
    let claims = json!({
        "iss": server.url, "sub": "external-7", "aud": "client",
        "exp": now + 300, "iat": now, "nonce": "nonce-1",
        "email": "alice@example.com", "name": "Alice", "picture":"avatar",
        "locale":"zh", "accessToken":"unexpected"
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.into());
    encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(KEY.private_key_pem().unwrap().as_bytes()).unwrap(),
    )
    .unwrap()
}

fn response(server: &Server, kid: &str) -> Value {
    json!({"access_token":"access","refresh_token":"renew","id_token":signed(server,kid)})
}

#[tokio::test]
async fn exchange_code_reads_discovery_and_validates_id_token() {
    let server = Server::new().await;
    let mut document = serde_json::to_value(discovery(&server, "key-1")).unwrap();
    document.as_object_mut().unwrap().remove("jwks");
    server.reply(document);
    server.reply(json!(keys("key-1")));
    server.reply(response(&server, "key-1"));
    let identity = provider(&server)
        .exchange("code", CALLBACK, Some("verifier"), Some("nonce-1"))
        .await
        .unwrap();
    assert_eq!(identity.subject, "external-7");
    assert_eq!(identity.provider, server.url);
    server.verify(&["/discovery", "/jwks", "/token"], true);
}

#[tokio::test]
async fn cached_discovery_survives_storage_and_is_reused_at_both_steps() {
    let server = Server::new().await;
    let provider = provider(&server);
    server.reply(json!(discovery(&server, "ignored-inline-key")));
    server.reply(json!(keys("key-1")));
    let snapshot = provider.discovery().await.unwrap();
    // 模拟应用将授权配置写入存储，在回调时重新读出。
    let stored = serde_json::to_vec(&snapshot).unwrap();
    let cached: Discovery = serde_json::from_slice(&stored).unwrap();
    assert_eq!(cached.jwks.keys[0].kid, "key-1");
    let url = provider
        .authorize_url_with(
            &cached,
            "state",
            CALLBACK,
            Some("nonce-1"),
            Some("challenge"),
            Some("S256"),
        )
        .unwrap();
    assert!(url.starts_with(&cached.authorization_endpoint));
    server.reply(response(&server, "key-1"));
    let user = provider
        .exchange_with(&cached, "code", CALLBACK, Some("verifier"), Some("nonce-1"))
        .await
        .unwrap();
    assert_eq!(user.subject, "external-7");
    assert_eq!(user.email.as_deref(), Some("alice@example.com"));
    server.verify(&["/discovery", "/jwks", "/token"], true);
}

#[tokio::test]
async fn unknown_kid_fetches_only_keys_and_verifies_the_original_response() {
    let server = Server::new().await;
    let cached = discovery(&server, "old");
    let provider = provider(&server).with_raw();
    server.reply(response(&server, "new"));
    server.reply(json!(keys("new")));
    let profile = provider
        .profile_with(&cached, "code", CALLBACK, None, Some("nonce-1"))
        .await
        .unwrap();
    assert_eq!(profile.identity().subject, "external-7");
    assert_eq!(profile.avatar.as_deref(), Some("avatar"));
    let raw = profile.raw.unwrap();
    assert_eq!(raw["locale"], "zh");
    for name in [
        "access_token",
        "accessToken",
        "refresh_token",
        "id_token",
        "nonce",
    ] {
        assert!(raw.get(name).is_none());
    }
    assert_eq!(cached.jwks.keys[0].kid, "old");
    server.verify(&["/token", "/jwks"], true);
}

#[tokio::test]
async fn missing_key_after_refresh_is_rejected_without_a_second_exchange() {
    let server = Server::new().await;
    let mut cached = discovery(&server, "old");
    cached.jwks.keys.clear();
    let mut provider = provider(&server);
    provider.config.jwks_endpoint = Some(format!("{}/configured-keys", server.url));
    server.reply(response(&server, "missing"));
    server.reply(json!(keys("other")));
    assert!(
        provider
            .exchange_with(&cached, "code", CALLBACK, None, Some("nonce-1"))
            .await
            .is_err()
    );
    server.verify(&["/token", "/configured-keys"], true);
}

#[tokio::test]
async fn invalid_signature_nonce_or_key_use_never_triggers_a_key_refresh() {
    let server = Server::new().await;
    let provider = provider(&server);
    let mut cached = discovery(&server, "current");
    let mut bad = signed(&server, "current");
    let first = bad.rfind('.').unwrap() + 1;
    let changed = if &bad[first..first + 1] == "A" {
        "B"
    } else {
        "A"
    };
    bad.replace_range(first..first + 1, changed);
    server.reply(json!({"id_token":bad}));
    assert!(
        provider
            .exchange_with(&cached, "one", CALLBACK, None, Some("nonce-1"))
            .await
            .is_err()
    );
    server.reply(response(&server, "current"));
    assert!(
        provider
            .exchange_with(&cached, "two", CALLBACK, None, Some("wrong"))
            .await
            .is_err()
    );
    cached.jwks.keys[0].use_ = "enc".into();
    server.reply(response(&server, "current"));
    assert!(
        provider
            .exchange_with(&cached, "three", CALLBACK, None, Some("nonce-1"))
            .await
            .is_err()
    );
    server.verify(&["/token", "/token", "/token"], true);
}

#[tokio::test]
async fn discovery_from_another_issuer_is_rejected_before_sending_the_code() {
    let server = Server::new().await;
    let provider = provider(&server);
    let mut cached = discovery(&server, "key-1");
    cached.issuer = "https://other.example".into();
    assert!(
        provider
            .authorize_url_with(&cached, "state", CALLBACK, None, None, None)
            .is_err()
    );
    assert!(
        provider
            .exchange_with(&cached, "code", CALLBACK, None, None)
            .await
            .is_err()
    );
    server.verify(&[], false);
}

#[tokio::test]
async fn default_profile_omits_raw_and_offline_verification_never_fetches_keys() {
    let server = Server::new().await;
    let provider = provider(&server);
    let cached = discovery(&server, "key-1");
    assert!(
        provider
            .verify_id(&signed(&server, "new"), &cached, None)
            .is_err()
    );
    server.reply(json!(cached));
    server.reply(json!(keys("key-1")));
    server.reply(response(&server, "key-1"));
    let profile = provider
        .profile("code", CALLBACK, None, Some("nonce-1"))
        .await
        .unwrap();
    assert!(profile.raw.is_none());
    assert_eq!(profile.identity().name.as_deref(), Some("Alice"));
    server.verify(&["/discovery", "/jwks", "/token"], true);
}
