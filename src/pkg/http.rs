use crate::error::{Error, Result};
use serde::de::DeserializeOwned;
use std::time::Duration;

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;

pub fn client(timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(timeout)
        .timeout(timeout)
        .build()
        .map_err(|error| Error::Internal(format!("Build HTTP client failed: {error}")))
}

/// 把 Provider 的网络失败和业务拒绝分开，供 Pipeline 决定是否重试。
pub fn provider(error: reqwest::Error, message: &str) -> Error {
    // 部分身份源把授权码和密钥放在查询参数里。错误可进入日志，不能带出请求地址。
    let error = error.without_url();
    let text = format!("{message}: {error}");
    let transient = error.is_timeout()
        || error.is_connect()
        || error.is_request()
        || error
            .status()
            .is_some_and(|status| status.is_server_error());
    if transient {
        Error::Transient(text)
    } else {
        Error::OAuthError(text)
    }
}

/// 在解析 Provider JSON 前限制响应大小，避免把异常大的原始资料带入内存。
pub async fn json<T: DeserializeOwned>(response: reqwest::Response, name: &str) -> Result<T> {
    let bytes = body(response, name).await?;
    serde_json::from_slice(&bytes)
        .map_err(|error| Error::OAuthError(format!("Invalid {name} JSON: {error}")))
}

/// 同时限制声明长度和实际读取长度。分块响应可能没有 Content-Length。
pub async fn body(mut response: reqwest::Response, name: &str) -> Result<Vec<u8>> {
    let too_large = || {
        Error::OAuthError(format!(
            "{name} response exceeds {MAX_RESPONSE_BYTES} bytes"
        ))
    };
    let size = response.content_length().unwrap_or(0);
    if size > MAX_RESPONSE_BYTES as u64 {
        return Err(too_large());
    }
    let mut bytes = Vec::with_capacity(size as usize);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| provider(error, &format!("Read {name} response failed")))?
    {
        if chunk.len() > MAX_RESPONSE_BYTES - bytes.len() {
            return Err(too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
