use super::Reason;
use super::run::{Effect, clean};
use crate::error::{Error, Result};
use crate::types::Identity;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// 明确标记不应进入日志、审计或可恢复运行状态的值。
/// JSON 上下文仍会保留字段名清理作为最后一道防线；调用方在有类型边界的
/// API 中应优先使用此类型，并只在真正需要的位置调用 `expose`。
#[derive(Clone, PartialEq, Eq)]
pub struct Sensitive<T>(pub T);
impl<T> std::fmt::Debug for Sensitive<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sensitive([redacted])")
    }
}

impl<T> Sensitive<T> {
    pub fn new(value: T) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

pub(crate) const MAX_VALUE_BYTES: usize = 64 * 1024;
const MAX_VALUE_DEPTH: usize = 16;
const MAX_OBJECT_FIELDS: usize = 256;
const MAX_ARRAY_ITEMS: usize = 1024;
const MAX_STRING_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Kind {
    Input,
    Check(String),
    Issue(String),
    Verify(String),
    Effect(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Edge {
    pub route: Option<String>,
    pub to: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Join {
    #[default]
    All,
    Any,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Node {
    pub id: String,
    pub kind: Kind,
    #[serde(default)]
    pub input: BTreeMap<String, Field>,
    #[serde(default)]
    pub output: BTreeMap<String, Field>,
    #[serde(default)]
    pub args: Value,
    #[serde(default)]
    pub once: bool,
    #[serde(default)]
    pub timeout: Option<u64>,
    #[serde(default)]
    pub retries: u32,
    #[serde(default)]
    pub idempotency: Option<String>,
    pub edges: Vec<Edge>,
    pub join: Join,
    /// Maximum number of times this node may execute. Required for cycles.
    pub limit: Option<u32>,
}

impl Node {
    pub fn input(id: impl Into<String>, names: Vec<String>) -> Self {
        let input = names
            .into_iter()
            .map(|field| (field, Field::new("any", false)))
            .collect();
        Self {
            id: id.into(),
            kind: Kind::Input,
            input,
            output: BTreeMap::new(),
            args: Value::Null,
            once: false,
            timeout: None,
            retries: 0,
            idempotency: None,
            edges: Vec::new(),
            join: Join::All,
            limit: None,
        }
    }

    pub fn check(id: impl Into<String>, kind: impl Into<String>) -> Self {
        Self::plain(id, Kind::Check(kind.into()))
    }

    pub fn issue(id: impl Into<String>, kind: impl Into<String>) -> Self {
        Self::plain(id, Kind::Issue(kind.into()))
    }

    pub fn verify(id: impl Into<String>, kind: impl Into<String>) -> Self {
        Self::plain(id, Kind::Verify(kind.into()))
    }

    pub fn effect(id: impl Into<String>, kind: impl Into<String>) -> Self {
        Self::plain(id, Kind::Effect(kind.into()))
    }

    pub fn edge(mut self, route: Option<impl Into<String>>, to: impl Into<String>) -> Self {
        self.edges.push(Edge {
            route: route.map(Into::into),
            to: to.into(),
        });
        self
    }

    pub fn args(mut self, args: Value) -> Self {
        self.args = args;
        self
    }

    pub fn once(mut self, once: bool) -> Self {
        self.once = once;
        self
    }

    pub fn timeout(mut self, timeout: u64) -> Self {
        self.timeout = Some(timeout.max(1));
        self
    }

    pub fn retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    pub fn idempotency(mut self, key: impl Into<String>) -> Self {
        self.idempotency = Some(key.into());
        self
    }

    pub fn join(mut self, join: Join) -> Self {
        self.join = join;
        self
    }

    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    fn plain(id: impl Into<String>, kind: Kind) -> Self {
        Self {
            id: id.into(),
            kind,
            input: BTreeMap::new(),
            output: BTreeMap::new(),
            args: Value::Null,
            once: false,
            timeout: None,
            retries: 0,
            idempotency: None,
            edges: Vec::new(),
            join: Join::All,
            limit: None,
        }
    }
}

/// 能力固定的输入或输出字段。
///
/// 字段由能力注册时声明，Pipeline 配置只能引用已经声明的字段。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Field {
    pub kind: String,
    #[serde(default = "required_field")]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
}

impl Field {
    pub fn new(kind: impl Into<String>, secret: bool) -> Self {
        Self {
            kind: kind.into(),
            required: true,
            secret,
        }
    }

    pub fn optional(kind: impl Into<String>, secret: bool) -> Self {
        Self {
            kind: kind.into(),
            required: false,
            secret,
        }
    }
}

fn required_field() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Context {
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub connection: Option<String>,
    pub identity: Option<Identity>,
    #[serde(default)]
    pub request: Value,
    #[serde(default)]
    pub meta: Map<String, Value>,
    pub data: Map<String, Value>,
    pub evidence: Vec<Evidence>,
}

impl Context {
    /// 校验跨请求上下文的大小，避免把任意大对象带入 Run 或 Runner。
    pub fn validate(&self) -> Result<()> {
        if serde_json::to_vec(self)
            .map(|bytes| bytes.len() > MAX_VALUE_BYTES)
            .unwrap_or(true)
        {
            return Err(Error::AuthFailed("Pipeline context is too large".into()));
        }
        check_shape(&self.request, 0)?;
        for value in self.meta.values() {
            check_shape(value, 0)?;
        }
        for value in self.data.values() {
            check_shape(value, 0)?;
        }
        for item in &self.evidence {
            check_shape(&item.data, 0)?;
        }
        Ok(())
    }

    /// 为当前节点创建执行视图。
    ///
    /// Run 内部会保留完整流程状态，但 Runner 只应看到当前节点继承到的
    /// 数据。这样自定义 Runner 不会因为读取 Context 而混用其他分支的输入。
    /// `request`、`meta` 和已经确认的身份仍按调用方上下文传入。
    pub(crate) fn view(
        &self,
        node: &str,
        data: Option<Value>,
        evidence: Vec<Evidence>,
        names: &std::collections::BTreeSet<String>,
    ) -> Self {
        let mut current = Map::new();
        if let Some(data) = data {
            current.insert(node.to_string(), data);
        }
        Self {
            protocol: self.protocol.clone(),
            connection: self.connection.clone(),
            identity: self.identity.clone(),
            request: clean(self.request.clone(), names),
            meta: self
                .meta
                .iter()
                .filter(|(key, _)| !super::run::private(key, names))
                .map(|(key, value)| (key.clone(), clean(value.clone(), names)))
                .collect(),
            data: current,
            evidence,
        }
    }
}

pub(crate) fn check_value(value: &Value, depth: usize) -> Result<()> {
    if serde_json::to_vec(value)
        .map(|bytes| bytes.len() > MAX_VALUE_BYTES)
        .unwrap_or(true)
    {
        return Err(Error::AuthFailed("Pipeline value is too large".into()));
    }
    check_shape(value, depth)
}

fn check_shape(value: &Value, depth: usize) -> Result<()> {
    if depth > MAX_VALUE_DEPTH {
        return Err(Error::AuthFailed(
            "Pipeline value is too deeply nested".into(),
        ));
    }
    match value {
        Value::String(text) if text.len() > MAX_STRING_BYTES => {
            Err(Error::AuthFailed("Pipeline text is too large".into()))
        }
        Value::Object(object) => {
            if object.len() > MAX_OBJECT_FIELDS {
                return Err(Error::AuthFailed(
                    "Pipeline object has too many fields".into(),
                ));
            }
            for value in object.values() {
                check_shape(value, depth + 1)?;
            }
            Ok(())
        }
        Value::Array(values) => {
            if values.len() > MAX_ARRAY_ITEMS {
                return Err(Error::AuthFailed(
                    "Pipeline array has too many items".into(),
                ));
            }
            for value in values {
                check_shape(value, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub node: String,
    pub at: i64,
    pub data: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Event {
    /// 用户提交当前输入节点或校验节点需要的原始数据。
    Input { node: String, data: Value, at: i64 },
    Pass {
        node: String,
        routes: Vec<String>,
        data: Value,
        identity: Option<Identity>,
        at: i64,
    },
    Fail {
        node: String,
        reason: Reason,
        retry: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Output {
    /// 终止整个流程。可选路由只能指向一个终止副作用，用于在拒绝前写入审计。
    Deny {
        reason: Reason,
        route: Option<String>,
        data: Value,
        at: i64,
    },
    Pass {
        routes: Vec<String>,
        data: Value,
        identity: Option<Identity>,
        at: i64,
    },
    /// 当前分支失败。Locked 直接尝试其他可用分支，Limited 暂停本节点等待重试。
    /// 其他原因仅在 retry 为 true 且节点尚有重试次数时允许重试。
    Fail { reason: Reason, retry: bool },
}

/// 调用方提供的节点执行器。执行器内部调用现有 issuer、sender、verifier 和 factor。
pub trait Runner: Send + Sync {
    fn supports(&self, _node: &Node) -> bool {
        true
    }

    /// 发布和执行共用的节点检查。内置 Runner 会列出缺失的依赖。
    fn validate(&self, node: &Node) -> Result<()> {
        if self.supports(node) {
            Ok(())
        } else {
            Err(Error::Unsupported(node.id.clone()))
        }
    }

    /// 发布时检查入口能否使用调用方提供的初始上下文。此时不执行认证。
    fn validate_start(&self, node: &Node, _context: &Context) -> Result<()> {
        self.validate(node)
    }

    fn version(&self, _node: &Node) -> u16 {
        1
    }

    fn run(&self, node: &Node, context: &Context) -> impl Future<Output = Result<Output>> + Send;
}

/// 调用方提供的副作用幂等存储。
///
/// `begin` 必须由存储实现原子占用同一个 key。新执行返回带 lease 的 `New`，
/// 已有完成结果返回 `Done`，仍在有效租约内的其他执行返回 `Busy`。
/// `New` 对应的占用必须带过期时间，进程崩溃后才能由其他进程接管。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Claim {
    New { lease: String },
    Busy,
    Done(Effect),
}

pub trait Effects: Send + Sync {
    /// 默认只在同一次登录中去重。确需跨流程复用时，调用方可以用业务操作编号构造键。
    fn key(&self, run_id: &str, local: &str) -> String {
        format!("{run_id}:{local}")
    }

    /// 原子占用 key，并创建 `timeout` 秒的租约。过期后允许其他进程接管。
    fn begin(&self, key: &str, timeout: u64) -> impl Future<Output = Result<Claim>> + Send;
    /// 只有持有同一个 lease 的执行者才能提交完成结果。
    fn complete(
        &self,
        key: &str,
        lease: &str,
        effect: Effect,
    ) -> impl Future<Output = Result<()>> + Send;
    /// 只有持有同一个 lease 的执行者才能释放占用。
    fn cancel(&self, key: &str, lease: &str) -> impl Future<Output = Result<()>> + Send;
}

/// 在内置能力之外组合自定义节点处理器。
///
/// `Primary` 优先处理节点；只有遇到不支持的节点类型时才回退到 `Backup`。
/// 这样调用方可以替换 bridge 的默认实现，也可以增加社交、企业、业务风控或自定义认证方式。
pub struct Fallback<Primary, Backup> {
    pub primary: Primary,
    pub backup: Backup,
}

impl<Primary, Backup> Fallback<Primary, Backup> {
    pub fn new(primary: Primary, backup: Backup) -> Self {
        Self { primary, backup }
    }
}

#[allow(async_fn_in_trait)]
impl<Primary, Backup> Runner for Fallback<Primary, Backup>
where
    Primary: Runner,
    Backup: Runner,
{
    fn supports(&self, node: &Node) -> bool {
        self.primary.supports(node) || self.backup.supports(node)
    }

    fn validate(&self, node: &Node) -> Result<()> {
        if self.primary.supports(node) {
            self.primary.validate(node)
        } else {
            match self.backup.validate(node) {
                Err(Error::Unsupported(_)) => self.primary.validate(node),
                result => result,
            }
        }
    }

    fn validate_start(&self, node: &Node, context: &Context) -> Result<()> {
        if self.primary.supports(node) {
            self.primary.validate_start(node, context)
        } else {
            match self.backup.validate_start(node, context) {
                Err(Error::Unsupported(_)) => self.primary.validate_start(node, context),
                result => result,
            }
        }
    }

    fn version(&self, node: &Node) -> u16 {
        if self.primary.supports(node) {
            self.primary.version(node)
        } else {
            self.backup.version(node)
        }
    }

    async fn run(&self, node: &Node, context: &Context) -> Result<Output> {
        if !self.primary.supports(node) {
            return if self.backup.supports(node) {
                self.backup.run(node, context).await
            } else {
                Err(Error::Unsupported(node.id.clone()))
            };
        }
        match self.primary.run(node, context).await {
            Err(Error::Unsupported(_))
                if self.backup.supports(node)
                    && self.primary.version(node) == self.backup.version(node) =>
            {
                self.backup.run(node, context).await
            }
            result => result,
        }
    }
}
