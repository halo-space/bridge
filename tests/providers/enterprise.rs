use super::server::{Server, client};
use halo::factor::{
    enterprise::{Dingtalk, Wecom, dingtalk, wecom},
    social::{Feishu, feishu},
};
use serde_json::json;

fn wecom_at(server: &Server) -> Wecom {
    Wecom::new(wecom::Config {
        corp_id: "corp".into(),
        agent_id: "agent".into(),
        corp_secret: "secret".into(),
    })
    .api(&server.url)
    .client(client())
}

fn dingtalk_at(server: &Server) -> Dingtalk {
    Dingtalk::new(dingtalk::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
    })
    .api(&server.url)
    .client(client())
}

#[tokio::test]
async fn wecom_uses_member_id_and_only_returns_explicitly_requested_details() {
    let server = Server::new().await;
    let provider = wecom_at(&server);
    for _ in 0..2 {
        server.reply(json!({"access_token":"temporary"}));
        server.reply(json!({"userid":"member","mobile":"123","name":"Alice","avatar":"www","user_ticket":"temporary"}));
    }
    let profile = provider.profile("one").await.unwrap();
    assert!(profile.raw.is_none());
    let identity = profile.identity();
    assert_eq!(identity.provider, "wecom");
    assert_eq!(identity.subject, "member");
    assert_eq!(identity.name.as_deref(), Some("Alice"));
    assert_eq!(identity.phone.as_deref(), Some("123"));
    let detail = provider.with_raw().profile("two").await.unwrap();
    assert_eq!(detail.avatar.as_deref(), Some("www"));
    let raw = detail.raw.unwrap();
    assert_eq!(raw["userid"], "member");
    assert!(raw.get("user_ticket").is_none());
    server.verify(
        &[
            "/cgi-bin/gettoken",
            "/cgi-bin/auth/getuserinfo",
            "/cgi-bin/gettoken",
            "/cgi-bin/auth/getuserinfo",
        ],
        true,
    );
}

#[tokio::test]
async fn dingtalk_keeps_subject_priority_and_uses_open_id_as_fallback() {
    let server = Server::new().await;
    let provider = dingtalk_at(&server);
    server.reply(json!({"accessToken":"temporary"}));
    server.reply(json!({"openId":"open","nick":"Alice"}));
    let user = provider.exchange("one").await.unwrap();
    assert_eq!(user.subject, "open");
    server.reply(json!({"accessToken":"temporary"}));
    server.reply(json!({"openId":"open","unionId":"union","nick":"Alice","email":"a@example.org"}));
    let profile = provider.with_raw().profile("two").await.unwrap();
    let user = profile.identity();
    assert_eq!(user.subject, "union");
    assert_eq!(user.provider, "dingtalk");
    assert_eq!(user.email.as_deref(), Some("a@example.org"));
    assert_eq!(profile.raw.unwrap()["openId"], "open");
    server.verify(
        &[
            "/v1.0/oauth2/userAccessToken",
            "/v1.0/contact/users/me",
            "/v1.0/oauth2/userAccessToken",
            "/v1.0/contact/users/me",
        ],
        true,
    );
}

#[tokio::test]
async fn no_member_identity_on_missing_or_blank_identifiers() {
    let server = Server::new().await;
    server.reply(json!({"access_token":"temporary"}));
    server.reply(json!({"errcode":40001,"errmsg":"invalid"}));
    assert!(wecom_at(&server).exchange("one").await.is_err());
    assert!(Dingtalk::identity(&json!({"unionId":"  "})).is_err());
    assert!(Wecom::identity(&json!({"UserId":""})).is_err());
    server.verify(&["/cgi-bin/gettoken", "/cgi-bin/auth/getuserinfo"], true);
}

#[tokio::test]
async fn feishu_profile_contains_user_data_only() {
    let server = Server::new().await;
    let provider = Feishu::new(feishu::Config {
        app_id: "id".into(),
        app_secret: "secret".into(),
    })
    .api(&server.url)
    .client(client())
    .with_raw();
    server.reply(json!({"app_access_token":"app-token"}));
    server.reply(json!({"data":{"access_token":"user-token"}}));
    let user = json!({"data":{"open_id":"open","union_id":"union","name":"Alice","extra":true}});
    server.reply(user.clone());
    let profile = provider.profile("one").await.unwrap();
    let identity = profile.identity();
    assert_eq!(identity.provider, "feishu");
    assert_eq!(identity.subject, "open");
    assert_eq!(profile.unionid.as_deref(), Some("union"));
    assert_eq!(profile.raw.unwrap(), user);
    server.verify(
        &[
            "/open-apis/auth/v3/app_access_token/internal",
            "/open-apis/authen/v1/access_token",
            "/open-apis/authen/v1/user_info",
        ],
        true,
    );
}
