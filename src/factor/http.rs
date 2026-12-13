//! 身份源实例持有客户端，按需初始化。调用方注入的客户端继续使用自己的连接池。
use crate::error::{Error, Result};
use crate::pkg::http::{DEFAULT_TIMEOUT, client};
use reqwest::{Client, IntoUrl, Method, RequestBuilder};
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Default)]
pub(super) struct Http {
    client: OnceLock<std::result::Result<Client, String>>,
    timeout: Option<Duration>,
}

impl Http {
    pub fn client(&mut self, client: Client) {
        self.client = OnceLock::from(Ok(client));
    }

    pub fn timeout(&mut self, timeout: Duration) {
        self.timeout = Some(timeout.max(Duration::from_secs(1)));
    }

    fn request(&self, method: Method, url: impl IntoUrl) -> Result<RequestBuilder> {
        let http = self
            .client
            .get_or_init(|| {
                client(self.timeout.unwrap_or(DEFAULT_TIMEOUT)).map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(|e| Error::Internal(e.clone()))?;
        let request = http.request(method, url);
        // 未显式配置时沿用注入的客户端策略。显式配置只作用于本身份源的请求。
        Ok(match self.timeout {
            Some(timeout) => request.timeout(timeout),
            None => request,
        })
    }

    pub fn get(&self, url: impl IntoUrl) -> Result<RequestBuilder> {
        self.request(Method::GET, url)
    }

    pub fn post(&self, url: impl IntoUrl) -> Result<RequestBuilder> {
        self.request(Method::POST, url)
    }
}
