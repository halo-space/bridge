use crate::error::Result;
use crate::factor::basic::magic::{self, Config};
use crate::store::Secrets;

pub struct Magic;

impl Magic {
    pub fn issue(
        config: Config,
        email: &str,
        subject: Option<&str>,
        scene: &str,
    ) -> Result<(String, String)> {
        let (token, url, _) = magic::issue(&config, email, subject, scene, None)?;
        Ok((token, url))
    }

    pub async fn create<K: Secrets>(
        config: Config,
        kv: &K,
        email: &str,
        subject: Option<&str>,
        scene: &str,
    ) -> Result<(String, String)> {
        let (token, url, payload) = magic::issue(&config, email, subject, scene, None)?;
        kv.set(&magic::key(&payload), &token, magic::ttl(&payload))
            .await?;
        Ok((token, url))
    }
}
