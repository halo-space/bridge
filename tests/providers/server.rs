//! 本机按顺序响应 JSON，记录连接和请求路径。URL 参数、凭证和请求正文不进入日志。
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

pub struct Server {
    pub url: String,
    state: Arc<Mutex<State>>,
    listener: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct State {
    replies: VecDeque<Value>,
    paths: Vec<String>,
    connections: usize,
    marked: usize,
}

impl Server {
    pub async fn new() -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        let listener = tokio::spawn(async move {
            while let Ok((stream, _)) = socket.accept().await {
                shared.lock().unwrap().connections += 1;
                tokio::spawn(serve(stream, shared.clone()));
            }
        });
        Self {
            url,
            state,
            listener,
        }
    }

    pub fn reply(&self, value: Value) {
        self.state.lock().unwrap().replies.push_back(value);
    }

    pub fn verify(&self, paths: &[&str], marked: bool) {
        let state = self.state.lock().unwrap();
        assert_eq!(state.paths, paths);
        assert_eq!(state.marked, if marked { paths.len() } else { 0 });
        assert!(state.replies.is_empty(), "unused responses");
        assert_eq!(state.connections, usize::from(!paths.is_empty()));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

async fn serve(stream: TcpStream, state: Arc<Mutex<State>>) -> std::io::Result<()> {
    let mut stream = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let path = line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .split('?')
            .next()
            .unwrap()
            .to_owned();
        let mut length = 0;
        let mut marked = false;
        loop {
            line.clear();
            if stream.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            if line == "\r\n" {
                break;
            }
            if let Some((name, val)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = val.trim().parse().unwrap();
                }
                if name.eq_ignore_ascii_case("x-bridge-test") {
                    marked = val.trim() == "shared";
                }
            }
        }
        stream.read_exact(&mut vec![0; length]).await?;
        let body = {
            let mut log = state.lock().unwrap();
            log.paths.push(path);
            log.marked += usize::from(marked);
            log.replies.pop_front().unwrap_or(Value::Null).to_string()
        };
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(reply.as_bytes()).await?;
    }
}

pub fn client() -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-bridge-test", "shared".parse().unwrap());
    reqwest::Client::builder()
        .no_proxy()
        .default_headers(headers)
        .build()
        .unwrap()
}
