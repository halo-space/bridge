use crate::error::{Error, Result};
use crate::store::Secrets;
pub mod click;
pub mod image;
pub mod rotate;
pub mod slider;

pub use self::{click::Click, image::Image, rotate::Rotate, slider::Slider};
use crate::validator::captcha::{CaptchaChallenge, CaptchaType};

/// 人机验证码签发。
pub struct Captcha {
    ttl_seconds: u64,
}

impl Default for Captcha {
    fn default() -> Self {
        Self::new(120)
    }
}

impl Captcha {
    pub fn new(ttl_seconds: u64) -> Self {
        Self {
            ttl_seconds: ttl_seconds.max(1),
        }
    }

    pub async fn issue<K: Secrets>(
        &self,
        kv: &K,
        captcha_type: CaptchaType,
    ) -> Result<CaptchaChallenge> {
        let id = format!("cap_{}", uuid::Uuid::new_v4().simple());
        let key = format!("cap:{id}");
        let (answer, challenge) = match captcha_type {
            CaptchaType::Image => {
                let (answer, background) = Image::issue(4);
                let challenge = CaptchaChallenge {
                    id: id.clone(),
                    captcha_type,
                    background,
                    slider: None,
                    y_offset: None,
                    prompt: None,
                };
                (answer, challenge)
            }
            CaptchaType::Slider => {
                let (target, background, slider, y) = Slider::issue();
                let challenge = CaptchaChallenge {
                    id: id.clone(),
                    captcha_type,
                    background,
                    slider: Some(slider),
                    y_offset: Some(y),
                    prompt: Some("请拖动滑块完成拼图".into()),
                };
                (target.to_string(), challenge)
            }
            CaptchaType::Rotate => {
                let (target, background) = Rotate::issue();
                let challenge = CaptchaChallenge {
                    id: id.clone(),
                    captcha_type,
                    background,
                    slider: None,
                    y_offset: None,
                    prompt: Some("请拖动滑块使图片旋转至正向角度".into()),
                };
                (target.to_string(), challenge)
            }
            CaptchaType::Click => {
                let (points, prompt, background) = Click::issue();
                let answer =
                    serde_json::to_string(&points).map_err(|e| Error::Internal(e.to_string()))?;
                let challenge = CaptchaChallenge {
                    id: id.clone(),
                    captcha_type,
                    background,
                    slider: None,
                    y_offset: None,
                    prompt: Some(prompt),
                };
                (answer, challenge)
            }
        };

        let type_value =
            serde_json::to_string(&captcha_type).map_err(|e| Error::Internal(e.to_string()))?;
        let attempts_key = format!("cap:attempts:{id}");
        let type_key = format!("cap:type:{id}");
        let write = async {
            kv.set(&attempts_key, "0", self.ttl_seconds).await?;
            kv.set(&type_key, &type_value, self.ttl_seconds).await?;
            kv.set(&key, &answer, self.ttl_seconds).await
        }
        .await;
        if let Err(error) = write {
            // Secrets 没有跨键事务，失败时尽量清理已写入的部分状态，
            // 避免后续 verifier 看到不完整的挑战。
            let _ = kv.del(&attempts_key).await;
            let _ = kv.del(&type_key).await;
            let _ = kv.del(&key).await;
            return Err(error);
        }
        Ok(challenge)
    }

    /// 签发校验成功后的短期通过凭证；校验逻辑由 verifier 独立完成。
    pub async fn token<K: Secrets>(&self, kv: &K, id: &str, ttl: u64) -> Result<String> {
        let token = format!("cpt_{}", uuid::Uuid::new_v4().simple());
        let token_key = format!("cpt:{token}");
        let passed_key = format!("cap:passed:{id}");
        // 先写入结果，再消费通过状态。这样存储写入失败时，调用方仍可重试，
        // 不会先丢失已经完成的人机校验。
        kv.set(&token_key, "1", ttl.max(1)).await?;
        if kv.take(&passed_key).await?.is_some() {
            return Ok(token);
        }
        let _ = kv.del(&token_key).await;
        Err(Error::CaptchaFailed("Captcha has not been verified".into()))
    }
}
