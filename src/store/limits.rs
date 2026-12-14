use crate::error::{Error, Result};

/// 一次节点执行的频控和锁定参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub limit: u32,
    pub window: u64,
    pub lock: u64,
}

impl Rule {
    pub const fn new(limit: u32, window: u64) -> Self {
        Self {
            limit,
            window,
            lock: 0,
        }
    }

    pub const fn lock(mut self, lock: u64) -> Self {
        self.lock = lock;
        self
    }
}

/// 频控或锁定检查的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// 当前操作暂缓。等待秒数由调用方提供，未知时返回 None。
    Limited {
        retry_after: Option<u64>,
    },
    /// 仅锁定当前认证方式，不代表整个账号被锁定。
    Locked {
        retry_after: Option<u64>,
    },
}

impl Decision {
    pub(crate) fn enforce(self) -> Result<()> {
        match self {
            Self::Allow => Ok(()),
            Self::Limited { retry_after } => Err(Error::Limited { retry_after }),
            Self::Locked { retry_after } => Err(Error::Locked { retry_after }),
        }
    }
}

pub trait Limits: Send + Sync {
    /// 返回 false 表示没有接入频控。Services 拒绝把带规则的节点交给此实现。
    fn enabled(&self) -> bool {
        true
    }

    /// 执行前检查当前节点的频控窗口和已有锁定状态。
    ///
    /// 这个方法用于短信、邮件、验证码或其他操作频控。它不代表认证成功，
    /// 也不会自动清除认证失败次数。调用方可以用 key 区分发送频控和登录校验。
    fn allow(&self, key: &str, rule: Rule) -> impl Future<Output = Result<Decision>> + Send;

    /// 统计一次认证失败，并返回当前锁定决策。
    ///
    /// 这个方法只由认证校验失败路径调用。调用方可以在这里递增失败次数，
    /// 并根据 `Rule::lock` 设置锁定截止时间。
    fn count(&self, _key: &str, _rule: Rule) -> impl Future<Output = Result<Decision>> + Send {
        std::future::ready(Ok(Decision::Allow))
    }

    /// 认证成功后清理连续失败状态。
    ///
    /// 这个方法只清除认证锁定相关状态，不要求清除发送频控窗口。
    fn reset(&self, _key: &str) -> impl Future<Output = Result<()>> + Send {
        std::future::ready(Ok(()))
    }
}

/// 不做限制的实现，不能用于声明了频控规则的内置节点。
#[derive(Debug, Clone, Copy, Default)]
pub struct Noop;

impl Limits for Noop {
    fn enabled(&self) -> bool {
        false
    }

    async fn allow(&self, _key: &str, _rule: Rule) -> Result<Decision> {
        Ok(Decision::Allow)
    }
}
