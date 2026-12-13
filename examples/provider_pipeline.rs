//! 用本机模拟的 GitHub 接口获取身份，再用应用选择的主体签发 Token。
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use halo::bridge::{
    Context, Error, Event, Identity, Node, Output, Pipeline, Progress, Result, Runner, State,
    factor::social::{Github, github},
    token::Token,
};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const CALLBACK: &str = "https://app.example.com/auth/github";

struct Login {
    provider: Github,
    state: String,
}

impl Runner for Login {
    async fn run(&self, node: &Node, context: &Context) -> Result<Output> {
        let input = &context.data[&node.id];
        let state = input["state"].as_str().ok_or(Error::InvalidCredentials)?;
        // 示例只有一次回调。生产中调用方应通过 State::take 原子消费短期存储里的 state。
        State::check(&self.state, state)?;
        let code = input["code"].as_str().ok_or(Error::InvalidCode)?;
        // 回调地址来自服务端配置。用户资料由 GitHub 接口返回。
        let identity = self.provider.exchange(code, CALLBACK).await?;
        Ok(Output::Pass {
            routes: vec![],
            data: json!({"subject":identity.subject}),
            identity: Some(identity),
            at: halo::pkg::time::now(),
        })
    }
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(serve(listener));
    let provider = Github::new(github::Config {
        client_id: "demo".into(),
        client_secret: "fixture".into(),
        scope: None,
    })
    .auth(&origin)
    .api(&origin);
    // 应用跳转时生成 state，回调只接收 code、state。
    let state = State::new();
    let url = provider.authorize_url(&state, CALLBACK)?;
    assert!(url.starts_with(&origin));
    let runner = Login {
        provider,
        state: state.clone(),
    };
    let pipeline = Pipeline::new(
        "callback",
        vec![
            Node::input("callback", vec!["code".into(), "state".into()])
                .edge(None::<String>, "github"),
            Node::verify("github", "custom.github"),
        ],
    );
    let (mut run, _) = pipeline.start(Context::default())?;
    pipeline.resume(
        &mut run,
        Event::Input {
            node: "callback".into(),
            data: json!({"code":"example-code","state":state}),
            at: 1,
        },
    )?;
    assert_eq!(pipeline.run(&mut run, &runner).await?, Progress::Done);
    server.await??;
    let identity = run
        .context
        .identity
        .as_ref()
        .ok_or(Error::InvalidCredentials)?;
    assert_eq!(identity.subject, "7");
    assert!(!serde_json::to_string(&run)?.contains("example-token"));
    // 应用已经决定该身份对应 user-10001。保留本次登录的来源，原始 GitHub ID 仍留在流程中。
    let application = Identity::new(&identity.provider, "user-10001");

    // 示例每次运行生成临时密钥。实际应用从自己的密钥管理系统加载签名密钥。
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token =
        Token::new(BASE64_URL_SAFE_NO_PAD.encode(bytes), "halo", 900, 86_400).with_provider();

    // 先签发应用令牌，再用预期的应用 ID 校验。不要打印令牌内容。
    let (access, refresh) = token.issue_identity("halo-console", &application, None)?;
    let claims = token.verify_access("halo-console", &access)?;
    assert_eq!(claims.sub, "user-10001");
    assert_eq!(claims.provider.as_deref(), Some("github"));
    let saved = token.verify_refresh("halo-console", &refresh)?;
    assert_eq!(saved.sub, claims.sub);
    assert_eq!(saved.provider, claims.provider);
    assert_eq!(identity.subject, "7");
    println!("GitHub 身份校验完成，应用令牌已保留本次登录的来源");
    Ok(())
}

// 只在本机接收两次请求。接入真实 GitHub 时删除此函数和上面的 auth、api 覆盖。
async fn serve(listener: TcpListener) -> std::io::Result<()> {
    for (request, body) in [
        (
            "POST /login/oauth/access_token ",
            json!({"access_token":"example-token"}),
        ),
        (
            "GET /user ",
            json!({"id":7,"login":"alice","email":"alice@example.com"}),
        ),
    ] {
        let (mut stream, _) = listener.accept().await?;
        let mut input = Vec::new();
        loop {
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await?;
            assert!(n > 0 && input.len() < 8192);
            input.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&input);
            let Some((head, data)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            assert!(head.starts_with(request));
            if request.starts_with("POST") {
                // 等待表单完整到达后立即检查，避免对错误请求一直等待。
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    .expect("GitHub exchange must send a form");
                if data.len() < length {
                    continue;
                }
                assert!(data.contains("code=example-code"));
            }
            if request.starts_with("GET") {
                assert!(
                    head.to_ascii_lowercase()
                        .contains("authorization: bearer example-token")
                );
            }
            break;
        }
        let body = body.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await?;
    }
    Ok(())
}
