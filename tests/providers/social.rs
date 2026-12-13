use super::server::{Server, client};
use halo::factor::social::{Github, Google, Wechat, github, google, wechat};
use serde_json::json;

const CALLBACK: &str = "https://app.example/callback";

fn github_at(server: &Server) -> Github {
    Github::new(github::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
        scope: None,
    })
    .auth(&server.url)
    .api(&server.url)
}

#[tokio::test]
async fn default_client_reuses_one_connection_for_two_logins() {
    let server = Server::new().await;
    let github = github_at(&server);
    for code in ["one", "two"] {
        server.reply(json!({"access_token":"temporary"}));
        server.reply(json!({"id":code,"email":"a@example.test"}));
        let user = github.exchange(code, CALLBACK).await.unwrap();
        assert_eq!(user.subject, code);
        assert_eq!(user.provider, "github");
    }
    server.verify(
        &[
            "/login/oauth/access_token",
            "/user",
            "/login/oauth/access_token",
            "/user",
        ],
        false,
    );
}

#[tokio::test]
async fn injected_pool_is_shared_across_providers_and_requests() {
    let server = Server::new().await;
    let client = client();
    let github = github_at(&server).client(client.clone());
    let google = Google::new(google::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
        scope: None,
    })
    .client(client)
    .auth(&server.url)
    .userinfo(format!("{}/userinfo", server.url));
    server.reply(json!({"access_token":"first"}));
    server.reply(json!({"id":7, "login":"name"}));
    server.reply(json!([{"email":"a@example.org","primary":true}]));
    let profile = github.profile("one", CALLBACK).await.unwrap();
    assert_eq!(profile.identity().email.as_deref(), Some("a@example.org"));
    assert_eq!(profile.identity().name.as_deref(), Some("name"));
    assert!(profile.raw.is_none());
    assert!(serde_json::to_value(profile).unwrap().get("raw").is_none());
    server.reply(json!({"access_token":"second"}));
    server.reply(json!({"sub":"g1","picture":"img","locale":"en"}));
    let profile = google.with_raw().profile("two", CALLBACK).await.unwrap();
    assert_eq!(profile.avatar.as_deref(), Some("img"));
    assert_eq!(profile.identity().subject, "g1");
    assert_eq!(
        profile.raw.unwrap(),
        json!({"sub":"g1","picture":"img","locale":"en"})
    );
    server.verify(
        &[
            "/login/oauth/access_token",
            "/user",
            "/user/emails",
            "/token",
            "/userinfo",
        ],
        true,
    );
}

#[tokio::test]
async fn wechat_profile_returns_details_without_redeeming_the_code_again() {
    let server = Server::new().await;
    let wechat = Wechat::new(wechat::Config {
        app_id: "id".into(),
        app_secret: "secret".into(),
        scope: None,
    })
    .client(client())
    .api(&server.url)
    .with_raw();
    server.reply(json!({"access_token":"first","openid":"wx","refresh_token":"renew"}));
    server.reply(
        json!({"openid":"wx","unionid":"shared","nickname":"Alice","headimgurl":"img",
        "access_token":"unexpected", "nested":[{"refreshToken":"secret","language":"zh"}]}),
    );
    let profile = wechat.profile("one").await.unwrap();
    let identity = profile.identity();
    assert_eq!(identity.subject, "wx");
    assert_eq!(identity.provider, "wechat");
    assert_eq!(identity.name.as_deref(), Some("Alice"));
    assert_eq!(profile.unionid.as_deref(), Some("shared"));
    assert_eq!(profile.avatar.as_deref(), Some("img"));
    let raw = profile.raw.unwrap();
    assert_eq!(raw["nested"], json!([{"language":"zh"}]));
    assert!(raw.get("access_token").is_none());
    assert!(raw.get("refresh_token").is_none());
    assert!(serde_json::to_value(identity).unwrap().get("raw").is_none());
    server.verify(&["/sns/oauth2/access_token", "/sns/userinfo"], true);
}

#[tokio::test]
async fn blank_or_inconsistent_subjects_are_not_identities() {
    assert!(Google::parse(&json!({"sub":" "})).is_err());
    assert!(Github::parse(&json!({"id":""})).is_err());
    let server = Server::new().await;
    server.reply(json!({"access_token":"token","openid":"first"}));
    server.reply(json!({"openid":"other"}));
    let wechat = Wechat::new(wechat::Config {
        app_id: "id".into(),
        app_secret: "secret".into(),
        scope: None,
    })
    .api(&server.url);
    assert!(wechat.exchange("one").await.is_err());
    server.verify(&["/sns/oauth2/access_token", "/sns/userinfo"], false);
}

#[tokio::test]
async fn provider_timeout_applies_to_injected_client() {
    use std::time::Duration;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let github = Github::new(github::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
        scope: None,
    })
    .auth(format!("http://{}", listener.local_addr().unwrap()))
    .timeout(Duration::from_secs(1))
    .client(client());
    // 监听端保持连接但不返回内容。外层超时防止配置丢失时测试挂起。
    let result = tokio::time::timeout(Duration::from_secs(4), github.exchange("code", CALLBACK))
        .await
        .unwrap();
    assert!(matches!(result, Err(halo::Error::Transient(_))));
}
