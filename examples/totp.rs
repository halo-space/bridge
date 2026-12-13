//! 运行 cargo run --example totp，模拟扫码绑定、首次确认和后续登录。
//! 示例不会输出密钥、动态码、绑定链接或二维码。
use halo::bridge::{
    Factors, Identity, Result, Totp, TotpBinding,
    factor::basic::code,
    pkg::totp::{Algorithm, Config},
    validator::{issuer, verifier},
};

// 示例只在内存里保存一份绑定。实际应用从自己的存储中读取并解密。
struct Store {
    owner: Identity,
    binding: TotpBinding,
}

impl Factors for Store {
    async fn find_totp(&self, identity: &Identity) -> Result<Option<TotpBinding>> {
        // 同时核对身份来源和主体，避免不同身份源的同名用户混用绑定。
        let matches =
            self.owner.provider == identity.provider && self.owner.subject == identity.subject;
        Ok(matches.then(|| self.binding.clone()))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // 1. 应用为新绑定选择参数。使用默认配置时写 Config::default() 即可。
    let config = Config {
        algorithm: Algorithm::Sha256,
        digits: 8,
        period: 60,
    };
    let secret = issuer::Totp::secret();
    let uri = issuer::Totp::uri("Halo", "alice@example.com", &secret, config)?;
    let _qr = issuer::Totp::qr(&uri)?;

    // 2. 模拟身份验证器按扫码参数计算首个动态码。实际应用只接收用户输入的数字。
    let now = halo::pkg::time::now() as u64;
    let entered = Totp::generate_with(&secret, now, config)?;
    let verifier = verifier::Totp::default().window(0);
    assert!(verifier.check(&secret, &entered, now, config)?);

    // 3. 首次校验通过后再启用绑定。密钥需要由调用方单独加密保存。
    let identity = Identity::new("local", "user:7");
    let store = Store {
        owner: identity.clone(),
        binding: TotpBinding {
            secret,
            enabled: true,
            config,
        },
    };

    // 4. 模拟下一周期登录。密码已确认身份，只需读取该身份的绑定并校验新动态码。
    let later = now + config.period;
    let entered = Totp::generate_with(&store.binding.secret, later, config)?;
    code::Totp::verify_with(&store, &identity, &entered, later, &verifier).await?;
    println!("TOTP 绑定确认和后续登录校验均通过");
    Ok(())
}
