use crate::error::Result;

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
    Deny { retry_after: u64 },
}

#[allow(async_fn_in_trait)]
pub trait Limits: Send + Sync {
    /// 检查当前节点是否可以在窗口内执行。
    ///
    /// 这个方法用于短信、邮件、验证码或其他操作频控。它不代表认证成功，
    /// 也不会自动清除认证失败次数。调用方可以用 key 区分发送频控和登录校验。
    async fn allow(&self, key: &str, limit: u32, window_secs: u64) -> Result<bool>;

    /// 统计一次认证失败，并返回当前锁定决策。
    ///
    /// 这个方法只由认证校验失败路径调用。调用方可以在这里递增失败次数，
    /// 并根据 `Rule::lock` 设置锁定截止时间。
    async fn count(&self, _key: &str, _rule: Rule) -> Result<Decision> {
        Ok(Decision::Allow)
    }

    /// 认证成功后清理连续失败状态。
    ///
    /// 这个方法只清除认证锁定相关状态，不要求清除发送频控窗口。
    async fn reset(&self, _key: &str) -> Result<()> {
        Ok(())
    }
}

/// 默认不限制的实现，便于只使用内置 Services 的调用方直接启动。
#[derive(Debug, Clone, Copy, Default)]
pub struct Noop;

impl Limits for Noop {
    async fn allow(&self, _key: &str, _limit: u32, _window_secs: u64) -> Result<bool> {
        Ok(true)
    }
}
