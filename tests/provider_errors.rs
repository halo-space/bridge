use halo::Error;
use halo::factor::enterprise::{Dingtalk, Wecom, dingtalk, wecom};
use halo::factor::social::{Feishu, Github, Google, Wechat, feishu, github, google, wechat};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const DEAD: &str = "http://127.0.0.1:1";

#[tokio::test]
async fn providers_surface_network_failures() {
    let github = Github::new(github::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
        scope: None,
    })
    .auth(DEAD);
    assert!(matches!(
        github.exchange("code", "https://app/callback").await,
        Err(Error::Transient(_))
    ));

    let google = Google::new(google::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
        scope: None,
    })
    .auth(DEAD);
    assert!(
        google
            .exchange("code", "https://app/callback")
            .await
            .is_err()
    );

    let wechat = Wechat::new(wechat::Config {
        app_id: "id".into(),
        app_secret: "secret".into(),
        scope: None,
    })
    .api(DEAD);
    assert!(wechat.exchange("code").await.is_err());

    let feishu = Feishu::new(feishu::Config {
        app_id: "id".into(),
        app_secret: "secret".into(),
    })
    .api(DEAD);
    assert!(feishu.exchange("code").await.is_err());

    let wecom = Wecom::new(wecom::Config {
        corp_id: "id".into(),
        agent_id: "agent".into(),
        corp_secret: "secret".into(),
    })
    .api(DEAD);
    assert!(wecom.exchange("code").await.is_err());

    let dingtalk = Dingtalk::new(dingtalk::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
    })
    .api(DEAD);
    assert!(dingtalk.exchange("code").await.is_err());
}

async fn endpoint(body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut request = [0_u8; 2048];
            let _ = stream.read(&mut request).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    });
    format!("http://{address}")
}

async fn sequence(bodies: Vec<&'static str>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for body in bodies {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0_u8; 2048];
                let _ = stream.read(&mut request).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        }
    });
    format!("http://{address}")
}

fn oauth_error<T>(result: halo::Result<T>, text: &str) {
    match result {
        Err(Error::OAuthError(message)) => assert!(message.contains(text), "{message}"),
        Err(error) => panic!("unexpected error: {error:?}"),
        Ok(_) => panic!("expected provider error"),
    }
}

#[tokio::test]
async fn providers_surface_business_errors() {
    let github = Github::new(github::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
        scope: None,
    })
    .auth(endpoint(r#"{"error":"bad_code","error_description":"invalid code"}"#).await);
    oauth_error(
        github.exchange("code", "https://app/callback").await,
        "invalid code",
    );

    let google = Google::new(google::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
        scope: None,
    })
    .auth(endpoint(r#"{"error":"invalid_grant","error_description":"expired code"}"#).await);
    oauth_error(
        google.exchange("code", "https://app/callback").await,
        "expired code",
    );

    let wechat = Wechat::new(wechat::Config {
        app_id: "id".into(),
        app_secret: "secret".into(),
        scope: None,
    })
    .api(endpoint(r#"{"errcode":40029,"errmsg":"invalid code"}"#).await);
    oauth_error(wechat.exchange("code").await, "invalid code");

    let feishu = Feishu::new(feishu::Config {
        app_id: "id".into(),
        app_secret: "secret".into(),
    })
    .api(endpoint(r#"{"code":999,"msg":"invalid app"}"#).await);
    oauth_error(feishu.exchange("code").await, "invalid app");

    let wecom = Wecom::new(wecom::Config {
        corp_id: "id".into(),
        agent_id: "agent".into(),
        corp_secret: "secret".into(),
    })
    .api(endpoint(r#"{"errcode":40014,"errmsg":"invalid corp"}"#).await);
    oauth_error(wecom.exchange("code").await, "invalid corp");

    let dingtalk = Dingtalk::new(dingtalk::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
    })
    .api(endpoint(r#"{"code":"invalid","message":"invalid app"}"#).await);
    oauth_error(dingtalk.exchange("code").await, "invalid app");
}

#[tokio::test]
async fn providers_complete_success_flows() {
    let github_endpoint = sequence(vec![
        r#"{"access_token":"gh-token"}"#,
        r#"{"id":7,"login":"alice","name":"Alice","email":"alice@example.com"}"#,
    ])
    .await;
    let github = Github::new(github::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
        scope: None,
    })
    .auth(&github_endpoint)
    .api(&github_endpoint);
    let identity = github
        .exchange("code", "https://app/callback")
        .await
        .unwrap();
    assert_eq!(identity.provider, "github");
    assert_eq!(identity.subject, "7");
    assert_eq!(identity.email.as_deref(), Some("alice@example.com"));

    let google_endpoint = sequence(vec![
        r#"{"access_token":"google-token"}"#,
        r#"{"sub":"google-1","email":"alice@example.com","name":"Alice"}"#,
    ])
    .await;
    let google = Google::new(google::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
        scope: None,
    })
    .auth(&google_endpoint)
    .userinfo(&google_endpoint);
    let identity = google
        .exchange("code", "https://app/callback")
        .await
        .unwrap();
    assert_eq!(identity.provider, "google");
    assert_eq!(identity.subject, "google-1");

    let wechat_endpoint = sequence(vec![
        r#"{"access_token":"wechat-token","openid":"wx-1"}"#,
        r#"{"openid":"wx-1","unionid":"union-1","nickname":"Alice"}"#,
    ])
    .await;
    let wechat = Wechat::new(wechat::Config {
        app_id: "id".into(),
        app_secret: "secret".into(),
        scope: None,
    })
    .api(&wechat_endpoint);
    let identity = wechat.exchange("code").await.unwrap();
    assert_eq!(identity.provider, "wechat");
    assert_eq!(identity.subject, "wx-1");
    assert_eq!(identity.name.as_deref(), Some("Alice"));

    let feishu_endpoint = sequence(vec![
        r#"{"app_access_token":"app-token"}"#,
        r#"{"data":{"access_token":"user-token"}}"#,
        r#"{"data":{"open_id":"fs-1","union_id":"union-1","name":"Alice"}}"#,
    ])
    .await;
    let feishu = Feishu::new(feishu::Config {
        app_id: "id".into(),
        app_secret: "secret".into(),
    })
    .api(&feishu_endpoint);
    let identity = feishu.exchange("code").await.unwrap();
    assert_eq!(identity.provider, "feishu");
    assert_eq!(identity.subject, "fs-1");

    let wecom_endpoint = sequence(vec![
        r#"{"access_token":"wecom-token"}"#,
        r#"{"UserId":"wecom-1","name":"Alice"}"#,
    ])
    .await;
    let wecom = Wecom::new(wecom::Config {
        corp_id: "id".into(),
        agent_id: "agent".into(),
        corp_secret: "secret".into(),
    })
    .api(&wecom_endpoint);
    let identity = wecom.exchange("code").await.unwrap();
    assert_eq!(identity.provider, "wecom");
    assert_eq!(identity.subject, "wecom-1");

    let dingtalk_endpoint = sequence(vec![
        r#"{"accessToken":"ding-token"}"#,
        r#"{"unionId":"ding-1","nick":"Alice"}"#,
    ])
    .await;
    let dingtalk = Dingtalk::new(dingtalk::Config {
        client_id: "id".into(),
        client_secret: "secret".into(),
    })
    .api(&dingtalk_endpoint);
    let identity = dingtalk.exchange("code").await.unwrap();
    assert_eq!(identity.provider, "dingtalk");
    assert_eq!(identity.subject, "ding-1");
}

#[tokio::test]
async fn provider_errors_omit_query_parameters_and_preserve_status() {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 2048];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let error = client
        .get(format!("http://{origin}/login?code=test-value"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap_err();
    let error = halo::pkg::http::provider(error, "exchange");
    assert!(matches!(error, Error::Transient(_)));
    assert!(error.to_string().contains("503"));
    assert!(!error.to_string().contains("test-value"));
}

#[tokio::test]
async fn chunked_responses_stop_at_the_byte_limit_before_end_of_stream() {
    use halo::pkg::http::{MAX_RESPONSE_BYTES, body};
    use std::time::Duration;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 2048];
        let _ = stream.read(&mut request).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
        stream
            .write_all(format!("{MAX_RESPONSE_BYTES:x}\r\n").as_bytes())
            .await
            .unwrap();
        stream
            .write_all(&vec![b'a'; MAX_RESPONSE_BYTES])
            .await
            .unwrap();
        stream.write_all(b"\r\n1\r\nb\r\n").await.unwrap();
        // 暂不发送最后的零长度块，确保读取方在超限时主动结束。
        std::future::pending::<()>().await;
    });
    let response = client
        .get(format!("http://{origin}/"))
        .send()
        .await
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), body(response, "test")).await;
    server.abort();
    assert!(
        matches!(result.unwrap(), Err(Error::OAuthError(reason)) if reason.contains("exceeds"))
    );
}

#[path = "providers/enterprise.rs"]
mod enterprise;
#[path = "providers/server.rs"]
mod server;
#[path = "providers/social.rs"]
mod social;
