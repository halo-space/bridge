//! 通过实际授权码交换和刷新检查来源，客户端和短期存储使用本地实现。
use super::{Identity, MemClients, MemSecrets, OAuthClient, oidc, token::Token};
use serde_json::json;

const CALLBACK: &str = "https://app.example/callback";

fn clients(refresh: bool) -> MemClients {
    let mut grant_types = vec!["authorization_code".into()];
    if refresh {
        grant_types.push("refresh_token".into());
    }
    MemClients {
        client: OAuthClient {
            client_id: "web".into(),
            client_secret: None,
            client_name: "Web".into(),
            redirect_uris: vec![CALLBACK.into()],
            grant_types,
            response_types: vec!["code".into()],
            scope: "openid".into(),
            is_public: true,
        },
    }
}

fn token() -> Token {
    Token::new("test-key-for-token-source-round-trip", "halo", 60, 600)
}

async fn exchange(clients: &MemClients, service: &Token, kv: &MemSecrets) -> oidc::TokenResponse {
    let (verifier, challenge) = oidc::Pkce::new();
    let code = oidc::Flow::issue_code_with_nonce(
        kv,
        "web",
        Identity::new("github", "app:7"),
        CALLBACK,
        "openid",
        Some(challenge),
        Some("S256".into()),
        Some("n".into()),
        60,
    )
    .await
    .unwrap();
    let request = oidc::TokenRequest {
        grant_type: "authorization_code".into(),
        code: Some(code),
        redirect_uri: Some(CALLBACK.into()),
        client_id: "web".into(),
        client_secret: None,
        code_verifier: Some(verifier),
        refresh_token: None,
    };
    oidc::Flow::exchange(clients, service, kv, &request)
        .await
        .unwrap()
}

async fn rotate(
    clients: &MemClients,
    service: &Token,
    kv: &MemSecrets,
    refresh: &str,
) -> oidc::TokenResponse {
    // 客户端附带的来源和主体不能影响刷新结果。
    let request = serde_json::from_value(json!({
        "grant_type": "refresh_token", "refresh_token": refresh, "client_id": "web",
        "sub": "other", "provider": "wechat"
    }))
    .unwrap();
    oidc::Flow::refresh_token(clients, service, kv, &request)
        .await
        .unwrap()
}

fn verify(
    response: &oidc::TokenResponse,
    provider: Option<&str>,
    nonce: Option<&str>,
) -> Option<i64> {
    let reader = token();
    let access = reader.verify_access("web", &response.access_token).unwrap();
    let id = reader
        .verify_id("web", response.id_token.as_deref().unwrap(), nonce)
        .unwrap();
    let refresh = response
        .refresh_token
        .as_ref()
        .map(|value| reader.verify_refresh("web", value).unwrap());
    for claims in [&access, &id].into_iter().chain(refresh.iter()) {
        assert_eq!(claims.sub, "app:7");
        assert_eq!(claims.provider.as_deref(), provider);
        assert_eq!(claims.iss, "halo");
        assert_eq!(claims.scope.as_deref(), Some("openid"));
    }
    refresh.map(|claims| claims.exp)
}

#[tokio::test]
async fn code_exchange_preserves_provider_without_refresh_grant() {
    let response = exchange(
        &clients(false),
        &token().with_provider(),
        &MemSecrets::new(),
    )
    .await;
    assert_eq!(verify(&response, Some("github"), Some("n")), None);
}

#[tokio::test]
async fn rotation_preserves_provider_subject_and_deadline() {
    let kv = MemSecrets::new();
    let clients = clients(true);
    let service = token().with_provider();
    let mut response = exchange(&clients, &service, &kv).await;
    let deadline = verify(&response, Some("github"), Some("n")).unwrap();
    for _ in 0..2 {
        let refresh = response.refresh_token.as_deref().unwrap();
        response = rotate(&clients, &service, &kv, refresh).await;
        assert_eq!(verify(&response, Some("github"), None), Some(deadline));
    }
}

#[tokio::test]
async fn rotation_never_guesses_the_provider_or_ignores_the_issuance_setting() {
    let kv = MemSecrets::new();
    let clients = clients(true);
    let enabled = token().with_provider();
    let disabled = token();
    for (before, after, provider) in [
        (&disabled, &enabled, None),
        (&enabled, &disabled, Some("github")),
    ] {
        let response = exchange(&clients, before, &kv).await;
        let deadline = verify(&response, provider, Some("n")).unwrap();
        let rotated = rotate(
            &clients,
            after,
            &kv,
            response.refresh_token.as_deref().unwrap(),
        )
        .await;
        assert_eq!(verify(&rotated, None, None), Some(deadline));
    }
}
