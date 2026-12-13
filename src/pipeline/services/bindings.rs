use super::*;
use crate::types::{Device, Identity, Passkey, TotpBinding};

// 未注入的槽位是 None。空枚举没有可构造的值，因而不存在会在运行时
// 返回假数据的默认存储。只有组合层需要满足所有原生异步 trait 的类型约束。
#[doc(hidden)]
pub enum Absent {}

macro_rules! absent {
    ($store:ident { $( $method:ident($($arg:ty),*) -> $output:ty; )* }) => {
        impl $store for Absent {
            $(async fn $method(&self, $(_: $arg),*) -> Result<$output> {
                match *self {}
            })*
        }
    };
}

absent!(Users {
    find_by_username(&str) -> Option<User>;
    find_by_phone(&str) -> Option<User>;
    find_by_email(&str) -> Option<User>;
});
absent!(Secrets {
    set(&str, &str, u64) -> ();
    get(&str) -> Option<String>;
    take(&str) -> Option<String>;
    take_if(&str, &str) -> bool;
    del(&str) -> ();
});
absent!(Factors { find_totp(&Identity) -> Option<TotpBinding>; });
absent!(Events { record_event(&AuditEvent) -> (); });
absent!(Passkeys {
    save(&str, Passkey) -> ();
    find(&str) -> Option<Passkey>;
    list(&str) -> Vec<Passkey>;
    update(&str, u32, Passkey) -> bool;
});
absent!(Devices {
    save(Device) -> ();
    find(&str) -> Option<Device>;
    update(Device) -> bool;
    revoke(&str) -> bool;
});

// 只改变传入依赖的类型。其余存储按值移动，调用方无需 Clone 或 'static。
macro_rules! inject {
    ($name:ident, $store:ident, [$($types:ident),+], $($others:ident),+) => {
        #[doc = concat!("接入调用方实现的 `", stringify!($store), "`。")]
        pub fn $name<T: $store>(self, value: T) -> Services<$($types),+> {
            Services { $name: Some(value), $($others: self.$others,)+ options: self.options }
        }
    };
}

impl Services {
    /// 不要求任何外部存储或通知通道。按流程需要逐个注入。
    pub fn new() -> Self {
        Self {
            secrets: None,
            users: None,
            factors: None,
            passkeys: None,
            events: None,
            devices: None,
            limits: None,
            options: Options::default(),
        }
    }
}

impl Default for Services {
    fn default() -> Self {
        Self::new()
    }
}

impl<S, U, F, P, E, D, L> Services<S, U, F, P, E, D, L> {
    inject! { secrets, Secrets, [T, U, F, P, E, D, L], users, factors, passkeys, events, devices, limits }
    inject! { users, Users, [S, T, F, P, E, D, L], secrets, factors, passkeys, events, devices, limits }
    inject! { factors, Factors, [S, U, T, P, E, D, L], secrets, users, passkeys, events, devices, limits }
    inject! { passkeys, Passkeys, [S, U, F, T, E, D, L], secrets, users, factors, events, devices, limits }
    inject! { events, Events, [S, U, F, P, T, D, L], secrets, users, factors, passkeys, devices, limits }
    inject! { devices, Devices, [S, U, F, P, E, T, L], secrets, users, factors, passkeys, events, limits }
    inject! { limits, Limits, [S, U, F, P, E, D, T], secrets, users, factors, passkeys, events, devices }
}
