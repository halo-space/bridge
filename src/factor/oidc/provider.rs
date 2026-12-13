mod authorize;
mod config;
mod discovery;
#[cfg(feature = "oidc")]
mod exchange;
mod verify;

#[cfg(feature = "oidc")]
use crate::factor::http::Http;
pub use crate::factor::profile::Profile;
pub use config::Config;
pub use discovery::Discovery;

pub struct Provider {
    pub config: Config,
    #[cfg(feature = "oidc")]
    http: Http,
    raw: bool,
}

impl Provider {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            #[cfg(feature = "oidc")]
            http: Http::default(),
            raw: false,
        }
    }

    /// 复用调用方的 HTTP 客户端和连接池。
    #[cfg(feature = "oidc")]
    pub fn client(mut self, client: reqwest::Client) -> Self {
        self.http.client(client);
        self
    }

    #[cfg(feature = "oidc")]
    pub fn timeout(mut self, timeout: std::time::Duration) -> Self {
        self.http.timeout(timeout);
        self
    }

    /// 只保留已通过验签的用户声明，不返回令牌响应。
    #[must_use]
    pub fn with_raw(mut self) -> Self {
        self.raw = true;
        self
    }
}
