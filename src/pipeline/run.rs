use super::{Context, Field, Kind, Node, Reason};
use crate::types::Identity;
use serde::ser::Error as SerError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Deserialize)]
pub struct Run {
    #[serde(default)]
    pub run_id: String,
    pub context: Context,
    pub current: Option<String>,
    pub ready: VecDeque<String>,
    #[serde(default)]
    pub cancelled: BTreeSet<String>,
    pub activated: BTreeSet<String>,
    pub completed: BTreeSet<String>,
    pub arrived: BTreeMap<String, BTreeSet<String>>,
    pub failed: BTreeMap<String, BTreeSet<String>>,
    pub visits: BTreeMap<String, u32>,
    /// 当前节点已消耗的重试次数。限流等待不占用重试额度。
    #[serde(default)]
    pub attempts: BTreeMap<String, u32>,
    pub steps: u32,
    /// 调用方设置的短期运行状态过期时间（Unix 秒）。
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub denied: Option<(String, Reason)>,
    /// 拒绝已经决定，正在等待最后一个副作用执行。恢复后不得转为成功。
    #[serde(default)]
    pub pending_denial: Option<(String, Reason)>,
    /// 已经收到输入、等待内置执行器校验的节点。
    #[serde(default)]
    pub submitted: BTreeSet<String>,
    /// 每个活动节点沿 DAG 继承的输入快照，避免不同分支混用数据。
    #[serde(default)]
    pub payloads: BTreeMap<String, Value>,
    #[serde(default)]
    pub pipeline_version: u16,
    #[serde(default)]
    pub pipeline_hash: Option<String>,
    #[serde(default)]
    pub effects: BTreeMap<String, Effect>,
    #[serde(default)]
    pub sensitive: BTreeSet<String>,
}

// 运行状态中可能还有尚未校验的密码、验证码或自定义输入。
impl std::fmt::Debug for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Run")
            .field("current", &self.current)
            .field("steps", &self.steps)
            .field("denied", &self.denied.is_some())
            .finish_non_exhaustive()
    }
}

impl Run {
    /// 设置运行状态的过期时间。调用方应把这个时间同时写入短期存储 TTL。
    pub fn expires_at(mut self, at: i64) -> Self {
        self.expires_at = Some(at);
        self
    }

    /// 清理运行状态中的短期认证材料，便于调用方保存剩余流程。
    ///
    /// 调用方应先把当前节点需要返回给浏览器或用户的内容保存到自己的
    /// 短期存储，再调用此方法。下一次提交输入时，调用方需要把被清理的
    /// `state`、验证码答案或其他材料重新放入输入数据。
    pub fn clear(&mut self) {
        let names = &self.sensitive;
        self.submitted.retain(|node| {
            self.payloads
                .get(node)
                .is_some_and(|data| !contains(data, names))
        });
        self.context.meta.retain(|key, _| !private(key, names));
        for value in self
            .context
            .data
            .values_mut()
            .chain(std::iter::once(&mut self.context.request))
            .chain(self.context.meta.values_mut())
            .chain(self.context.evidence.iter_mut().map(|item| &mut item.data))
            .chain(self.payloads.values_mut())
            .chain(self.effects.values_mut().map(|effect| &mut effect.data))
        {
            redact(value, names);
        }
    }

    pub(super) fn protect_input(&mut self, node: &Node, data: &Value) {
        // Passkey 也接受名为 input 的浏览器响应。其他能力可正常使用同名字段。
        if matches!(&node.kind, Kind::Verify(code) if code=="passkey")
            && data.get("input").is_some()
            && self.sensitive.insert("input".into())
        {
            self.redact_history();
        }
        self.protect(&node.input, data);
    }

    pub(super) fn protect(&mut self, fields: &BTreeMap<String, Field>, data: &Value) {
        let before = self.sensitive.len();
        for (name, field) in fields {
            if field.secret && data.get(name).is_some() {
                self.sensitive.insert(name.clone());
            }
        }
        if self.sensitive.len() != before {
            self.redact_history();
        }
    }

    // 下游可能首次声明一个上游输入为敏感字段。已记录的证据也需同步清理。
    fn redact_history(&mut self) {
        for item in &mut self.context.evidence {
            redact(&mut item.data, &self.sensitive);
        }
        for effect in self.effects.values_mut() {
            redact(&mut effect.data, &self.sensitive);
        }
    }

    pub(super) fn clear_completed(&mut self, preserve: Option<&str>) {
        // 已完成节点的公开结果保留在 context，输入快照只供活动节点使用。
        self.payloads.retain(|id, _| !self.completed.contains(id));
        for node in &self.completed {
            if preserve == Some(node.as_str()) {
                continue;
            }
            if let Some(value) = self.context.data.get_mut(node) {
                redact(value, &self.sensitive);
            }
        }
    }

    pub(super) fn has_secrets(&self) -> bool {
        let names = &self.sensitive;
        self.context.meta.keys().any(|key| private(key, names))
            || self
                .context
                .data
                .values()
                .chain(std::iter::once(&self.context.request))
                .chain(self.context.meta.values())
                .chain(self.context.evidence.iter().map(|item| &item.data))
                .chain(self.payloads.values())
                .chain(self.effects.values().map(|effect| &effect.data))
                .any(|value| contains(value, names))
    }
}

#[derive(Serialize)]
struct RunWire<'a> {
    run_id: &'a String,
    context: &'a Context,
    current: &'a Option<String>,
    ready: &'a VecDeque<String>,
    cancelled: &'a BTreeSet<String>,
    activated: &'a BTreeSet<String>,
    completed: &'a BTreeSet<String>,
    arrived: &'a BTreeMap<String, BTreeSet<String>>,
    failed: &'a BTreeMap<String, BTreeSet<String>>,
    visits: &'a BTreeMap<String, u32>,
    attempts: &'a BTreeMap<String, u32>,
    steps: u32,
    expires_at: &'a Option<i64>,
    denied: &'a Option<(String, Reason)>,
    pending_denial: &'a Option<(String, Reason)>,
    submitted: &'a BTreeSet<String>,
    payloads: &'a BTreeMap<String, Value>,
    pipeline_version: u16,
    pipeline_hash: &'a Option<String>,
    effects: &'a BTreeMap<String, Effect>,
    sensitive: &'a BTreeSet<String>,
}

struct Budget(usize);

impl std::io::Write for Budget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| std::io::Error::other("Pipeline Run is too large"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Serialize for Run {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if self.has_secrets() {
            return Err(S::Error::custom(
                "Pipeline Run contains pending authentication material; execute or clear it before persistence",
            ));
        }
        self.validate_size().map_err(S::Error::custom)?;
        let wire = RunWire {
            run_id: &self.run_id,
            context: &self.context,
            current: &self.current,
            ready: &self.ready,
            cancelled: &self.cancelled,
            activated: &self.activated,
            completed: &self.completed,
            arrived: &self.arrived,
            failed: &self.failed,
            visits: &self.visits,
            attempts: &self.attempts,
            steps: self.steps,
            expires_at: &self.expires_at,
            denied: &self.denied,
            pending_denial: &self.pending_denial,
            submitted: &self.submitted,
            payloads: &self.payloads,
            pipeline_version: self.pipeline_version,
            pipeline_hash: &self.pipeline_hash,
            effects: &self.effects,
            sensitive: &self.sensitive,
        };
        // 用紧凑 JSON 计量，避免分配第二份快照。
        serde_json::to_writer(Budget(super::restore::MAX_RUN_BYTES), &wire)
            .map_err(S::Error::custom)?;
        wire.serialize(serializer)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Effect {
    pub routes: Vec<String>,
    pub data: Value,
    pub identity: Option<Identity>,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Progress {
    Need {
        node: String,
        kind: String,
        fields: Vec<String>,
    },
    Retry {
        node: String,
        reason: Reason,
    },
    Deny {
        node: String,
        reason: Reason,
    },
    Done,
}

pub(super) fn clean(mut value: Value, names: &BTreeSet<String>) -> Value {
    redact(&mut value, names);
    value
}

fn redact(value: &mut Value, names: &BTreeSet<String>) {
    match value {
        Value::Object(object) => {
            object.retain(|key, _| !private(key, names));
            for value in object.values_mut() {
                redact(value, names);
            }
        }
        Value::Array(values) => {
            for value in values {
                redact(value, names);
            }
        }
        _ => {}
    }
}

fn contains(value: &Value, names: &BTreeSet<String>) -> bool {
    match value {
        Value::Object(object) => object
            .iter()
            .any(|(key, value)| private(key, names) || contains(value, names)),
        Value::Array(values) => values.iter().any(|value| contains(value, names)),
        _ => false,
    }
}

pub(super) fn private(name: &str, names: &BTreeSet<String>) -> bool {
    names.contains(name) || secret_name(name)
}

pub(crate) fn secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "password"
            | "passwd"
            | "passcode"
            | "code"
            | "totp"
            | "token"
            | "secret"
            | "credential"
            | "signature"
            | "state"
            | "nonce"
            | "answer"
            | "text"
            | "challenge"
            | "otp"
            | "proof"
            | "offset_x"
            | "angle"
            | "points"
            | "client_data_json"
            | "authenticator_data"
            | "user_handle"
            | "attestation_object"
            | "assertion"
            | "password_hash"
            | "client_secret"
            | "access_token"
            | "refresh_token"
            | "verification_code"
            | "captcha_code"
            | "state_key"
            | "code_key"
    ) || name.ends_with("_token")
        || name.ends_with("_secret")
        || name.ends_with("_password")
        || name.ends_with("_credential")
        || name.ends_with("_signature")
}
