//! # bridge
//!
//! 组合登录方式、验证码和身份协议。调用方提供存储、业务账号和登录后的处理逻辑。
//!
//! ## 声明输入字段并生成验证码
//!
//! ```
//! use halo::bridge::{Cards, Op, validator::issuer::Code};
//!
//! // 启动时声明固定的输入字段，最后一个参数表示验证码需要保密。
//! let cards = Cards::new().field(Op::Input, "sms", "code", "string", true);
//! let card = cards.card(Op::Input, "sms").unwrap();
//! assert!(card.fields["code"].secret);
//!
//! // 页面读取 input 来生成表单，无需把字段写回节点配置。
//! let schema = cards.schema();
//! assert_eq!(schema["operations"]["input"][0]["input"]["code"]["secret"], true);
//!
//! // 只生成数字。需要保存有效期时，另用 Code::issue 和调用方的 Secrets。
//! let code = Code::code(6);
//! assert_eq!(code.len(), 6);
//! assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
//! ```
//!
//! ## 签发并检查邮件登录链接
//!
//! ```
//! use halo::bridge::{magic, validator::{issuer, verifier}};
//!
//! // 示例在同一进程使用随机密钥。跨进程时由应用加载相同的签名密钥。
//! let config = magic::Config::default();
//! let (token, _) = issuer::Magic::issue(config.clone(), "alice@example.com", None, "login")?;
//!
//! // 此处检查签名和过期时间。要求单次登录时使用 create 和 take 配合存储。
//! let payload: magic::Payload = verifier::Magic::verify(config, &token)?;
//! assert_eq!(payload.email, "alice@example.com");
//! # Ok::<(), halo::Error>(())
//! ```
//!
//! ## 模块
//!
//! - `factor`: 登录因子（基础凭证、社交登录、企业身份源和 Passkey）
//! - `pkg`: 可复用安全算法（密码、RSA、TOTP、恢复码）
//! - `validator`: 认证材料能力（issuer、sender、verifier）
//! - `rules`: 认证规则（密码复杂度和登录锁定）
//! - `token`: 令牌生成与校验（JWT Claims 签发、动态扩展 Claims、JWKS 公钥导出）
//! - `factor::oidc`: OIDC / OAuth2 登录因子（发现、授权码、PKCE、state、nonce）
//! - `store`: 存储契约 Trait（零数据库硬依赖，由外部调用方按需实现）
//! - `risk`: 自适应风险风控决策引擎（异地登录、设备指纹、暴力尝试自适应 Step-up MFA 与阻断）
//! - `audit`: 企业级安全审计事件标准（对齐 SOC 2 / 等保 2.0 三级标准）

pub mod audit;
pub mod error;
pub mod factor;
pub mod pipeline;
pub mod pkg;
pub mod risk;
pub mod rules;
pub mod store;
pub mod token;
pub mod types;
pub mod validator;

mod exports;
pub use exports::*;

/// 调用方可从 halo::bridge 导入模块和公共类型。
pub mod bridge {
    pub use crate::exports::*;
    pub use crate::{
        audit, error, factor, pipeline, pkg, risk, rules, store, token, types, validator,
    };
}
