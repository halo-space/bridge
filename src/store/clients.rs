use crate::error::Result;
use crate::types::OAuthClient;
pub trait Clients: Send + Sync {
    fn find_client(
        &self,
        client_id: &str,
    ) -> impl Future<Output = Result<Option<OAuthClient>>> + Send;
}
