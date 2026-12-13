//! 用户登录因子。

#[cfg(any(feature = "social", feature = "enterprise", feature = "oidc"))]
mod http;
mod profile;

pub mod basic;
#[cfg(feature = "enterprise")]
pub mod enterprise;
pub mod oidc;
pub mod passkey;
#[cfg(feature = "social")]
pub mod social;
