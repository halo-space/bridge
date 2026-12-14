use super::contract::{is_kind, matches_kind};
use super::{Edge, Field, Join, Node, Pipeline, Runner};
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Input,
    Check,
    Issue,
    Verify,
    Effect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeConfig {
    #[serde(default)]
    pub route: Option<String>,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub id: String,
    #[serde(rename = "type")]
    pub op: Op,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub args: Value,
    #[serde(default)]
    pub edges: Vec<EdgeConfig>,
    #[serde(default)]
    pub join: Join,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default)]
    pub once: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    #[serde(default)]
    pub retries: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineConfig {
    #[serde(default = "default_version")]
    pub version: u16,
    pub start: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_steps: Option<u32>,
    pub nodes: Vec<NodeConfig>,
}

fn default_version() -> u16 {
    1
}

impl PipelineConfig {
    pub fn compile_with(&self, cards: &Cards) -> Result<Pipeline> {
        cards.validate_cards()?;
        if self.max_steps == Some(0) {
            return Err(Error::Internal(
                "Pipeline max steps must be positive".into(),
            ));
        }
        if self.version != 1 {
            return Err(Error::Internal(format!(
                "Unsupported pipeline config version: {}",
                self.version
            )));
        }
        let version = self.version;
        let mut nodes = Vec::with_capacity(self.nodes.len());
        let mut contracts = Vec::with_capacity(self.nodes.len());
        for item in &self.nodes {
            let code = item.code.as_deref().unwrap_or_default();
            let card = cards.card(item.op, code).ok_or_else(|| {
                Error::Internal(format!(
                    "Pipeline capability is not registered: {:?}/{}",
                    item.op, code
                ))
            })?;
            validate_args(item, card, code)?;
            nodes.push(item.compile(code, card));
            contracts.push(card);
        }
        let hash = digest(&(self, contracts))?;
        let mut pipeline = Pipeline::new(&self.start, nodes);
        if let Some(max_steps) = self.max_steps {
            pipeline = pipeline.max_steps(max_steps);
        }
        pipeline.validate()?;
        Ok(pipeline.stamp(version, hash))
    }
}

pub(super) fn digest(config: &impl Serialize) -> Result<String> {
    let data = serde_json::to_vec(config)
        .map_err(|e| Error::Internal(format!("Serialize pipeline config failed: {e}")))?;
    Ok(Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

impl NodeConfig {
    fn compile(&self, code: &str, card: &Card) -> Node {
        let mut node = match self.op {
            Op::Input => Node::input(&self.id, Vec::new()),
            Op::Check => Node::check(&self.id, code),
            Op::Issue => Node::issue(&self.id, code),
            Op::Verify => Node::verify(&self.id, code),
            Op::Effect => Node::effect(&self.id, code),
        };
        node.args = self.args.clone();
        node.join = self.join;
        node.limit = self.limit;
        node.once = self.once;
        node.timeout = self.timeout;
        node.retries = self.retries;
        node.idempotency = self.idempotency.clone();
        node.edges = self
            .edges
            .iter()
            .map(|edge| Edge {
                route: edge.route.clone(),
                to: edge.to.clone(),
            })
            .collect();
        node.input = card.fields.clone();
        node.output = card.output.clone();
        node
    }
}

/// 页面配置发布前使用的能力码表。未注册的 code 不允许发布。
#[derive(Debug, Clone, Default)]
pub struct Cards {
    pub(super) values: BTreeMap<Op, BTreeMap<String, Card>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Card {
    pub version: u16,
    /// Rust 侧保留 fields，编辑器从 operations 的 input 读取同一份字段声明。
    #[serde(default, alias = "input")]
    pub fields: BTreeMap<String, Field>,
    pub args: BTreeMap<String, Arg>,
    #[serde(default)]
    pub output: BTreeMap<String, Field>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Arg {
    pub kind: String,
    pub required: bool,
    pub secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Secret {
    pub key: String,
}

impl Secret {
    pub fn new(key: impl Into<String>) -> Self {
        Self { key: key.into() }
    }

    pub fn value(&self) -> Value {
        json!({ "$secret": self.key })
    }

    pub async fn resolve<R: Resolve>(&self, source: &R) -> Result<String> {
        source.secret(&self.key).await
    }
}

pub fn secret(key: impl Into<String>) -> Value {
    Secret::new(key).value()
}

pub trait Resolve: Send + Sync {
    fn secret(&self, key: &str) -> impl Future<Output = Result<String>> + Send;
}

impl Cards {
    pub fn new() -> Self {
        Self::default()
    }

    fn entry(&mut self, op: Op, code: impl Into<String>) -> &mut Card {
        self.values
            .entry(op)
            .or_default()
            .entry(code.into())
            .or_insert_with(|| Card {
                version: 1,
                fields: BTreeMap::new(),
                args: BTreeMap::new(),
                output: BTreeMap::new(),
            })
    }

    pub fn add(mut self, op: Op, code: impl Into<String>) -> Self {
        self.entry(op, code);
        self
    }

    /// 注册能力固定的输入字段。
    pub fn field(
        mut self,
        op: Op,
        code: impl Into<String>,
        name: impl Into<String>,
        kind: impl Into<String>,
        secret: bool,
    ) -> Self {
        self.entry(op, code)
            .fields
            .insert(name.into(), Field::new(kind, secret));
        self
    }

    /// 注册能力固定但可以省略的输入字段。
    pub fn optional(
        mut self,
        op: Op,
        code: impl Into<String>,
        name: impl Into<String>,
        kind: impl Into<String>,
        secret: bool,
    ) -> Self {
        self.entry(op, code)
            .fields
            .insert(name.into(), Field::optional(kind, secret));
        self
    }

    /// 注册能力固定的输出字段。
    pub fn output(
        mut self,
        op: Op,
        code: impl Into<String>,
        name: impl Into<String>,
        kind: impl Into<String>,
        secret: bool,
    ) -> Self {
        self.entry(op, code)
            .output
            .insert(name.into(), Field::new(kind, secret));
        self
    }

    pub fn args(mut self, op: Op, code: impl Into<String>, names: Vec<String>) -> Self {
        self.entry(op, code)
            .args
            .extend(names.into_iter().map(|field| {
                (
                    field,
                    Arg {
                        kind: "string".into(),
                        required: true,
                        secret: false,
                    },
                )
            }));
        self
    }

    pub fn version(mut self, op: Op, code: impl Into<String>, version: u16) -> Self {
        self.entry(op, code).version = version;
        self
    }

    pub fn arg(
        mut self,
        op: Op,
        code: impl Into<String>,
        name: impl Into<String>,
        kind: impl Into<String>,
        required: bool,
        secret: bool,
    ) -> Self {
        self.entry(op, code).args.insert(
            name.into(),
            Arg {
                kind: kind.into(),
                required,
                secret,
            },
        );
        self
    }

    pub fn supports(&self, op: Op, code: &str) -> bool {
        self.values
            .get(&op)
            .is_some_and(|cards| cards.contains_key(code))
    }

    pub fn card(&self, op: Op, code: &str) -> Option<&Card> {
        self.values.get(&op).and_then(|cards| cards.get(code))
    }

    /// 校验完整配置。需要执行时直接调用 compile_with，避免编译两次。
    pub fn validate(&self, config: &PipelineConfig) -> Result<()> {
        config.compile_with(self).map(|_| ())
    }

    fn validate_cards(&self) -> Result<()> {
        for (op, cards) in &self.values {
            for (code, card) in cards {
                if code.trim().is_empty() || card.version == 0 {
                    return Err(Error::Internal(format!(
                        "Invalid pipeline card: {:?}/{}",
                        op, code
                    )));
                }
                for (name, arg) in &card.args {
                    if name.trim().is_empty() || !is_kind(&arg.kind) {
                        return Err(Error::Internal(format!(
                            "Invalid pipeline card argument: {:?}/{}",
                            op, code
                        )));
                    }
                }
                for (name, field) in card.fields.iter().chain(card.output.iter()) {
                    if name.trim().is_empty() || field.kind.trim().is_empty() {
                        return Err(Error::Internal(format!(
                            "Invalid pipeline card field: {:?}/{}",
                            op, code
                        )));
                    }
                    if !is_kind(field.kind.as_str()) {
                        return Err(Error::Internal(format!(
                            "Unsupported pipeline card field type: {:?}/{} -> {}",
                            op, code, name
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// 发布前检查 Pipeline 中的能力是否有匹配的 Runner 实现和版本。
    ///
    /// 这里只做兼容性预检查，不执行任何认证节点；真正执行由 `Pipeline::run` 完成。
    pub fn run<R: Runner>(&self, pipeline: &Pipeline, runner: &R) -> Result<()> {
        self.run_with(pipeline, runner, &super::Context::default())
    }

    /// 预检从已确认身份开始的流程。调用方执行时应传入具有相同前置条件的上下文。
    pub fn run_with<R: Runner>(
        &self,
        pipeline: &Pipeline,
        runner: &R,
        context: &super::Context,
    ) -> Result<()> {
        pipeline.validate()?;
        // 连续表单不可能产生身份，首个由 Runner 执行的节点仍使用初始身份。
        let mut entry = &pipeline.nodes[&pipeline.start];
        for _ in 0..pipeline.nodes.len() {
            if !matches!(entry.kind, super::Kind::Input) {
                break;
            }
            let Some(edge) = entry.edges.first() else {
                break;
            };
            entry = &pipeline.nodes[&edge.to];
        }
        let mut missing = Vec::new();
        for node in pipeline.nodes() {
            if matches!(node.kind, super::Kind::Input) {
                continue;
            }
            let result = if node.id == entry.id {
                runner.validate_start(node, context)
            } else {
                runner.validate(node)
            };
            match result {
                Err(Error::Missing(detail)) => missing.push(detail),
                result => result?,
            }
            if let Some(code) = node_code(&node.kind) {
                let op = node_op(&node.kind);
                let card = self
                    .card(op, code)
                    .ok_or_else(|| Error::Unsupported(format!("{op:?}/{code}")))?;
                if runner.version(node) != card.version {
                    return Err(Error::Internal(format!(
                        "Pipeline capability version mismatch: {:?}/{}",
                        op, code
                    )));
                }
            }
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(Error::Missing(missing.join("\n")))
        }
    }
}

fn validate_args(node: &NodeConfig, card: &Card, code: &str) -> Result<()> {
    let args = match &node.args {
        Value::Null => None,
        Value::Object(values) => Some(values),
        _ => {
            return Err(Error::Internal(format!(
                "Pipeline capability arguments must be an object: {}",
                node.id
            )));
        }
    };
    for (field, value) in args.into_iter().flat_map(|values| values.iter()) {
        let Some(arg) = card.args.get(field) else {
            return Err(Error::Internal(format!(
                "Pipeline capability argument is unknown: {:?}/{} -> {}",
                node.op, code, field
            )));
        };
        if arg.secret {
            let valid = value
                .get("$secret")
                .and_then(Value::as_str)
                .is_some_and(|key| !key.trim().is_empty())
                && value.as_object().is_some_and(|object| object.len() == 1);
            if !valid {
                return Err(Error::Internal(format!(
                    "Pipeline secret argument is invalid: {:?}/{} -> {}",
                    node.op, code, field
                )));
            }
        } else if !matches_kind(value, &arg.kind) {
            return Err(Error::Internal(format!(
                "Pipeline capability argument has wrong type: {:?}/{} -> {}",
                node.op, code, field
            )));
        }
    }
    for (field, arg) in &card.args {
        if arg.required && args.is_none_or(|values| values.get(field).is_none()) {
            return Err(Error::Internal(format!(
                "Pipeline capability argument is missing: {:?}/{} -> {}",
                node.op, code, field
            )));
        }
    }
    Ok(())
}

pub(super) fn node_code(kind: &super::Kind) -> Option<&str> {
    match kind {
        super::Kind::Input => None,
        super::Kind::Check(code)
        | super::Kind::Issue(code)
        | super::Kind::Verify(code)
        | super::Kind::Effect(code) => Some(code),
    }
}

pub(super) fn node_op(kind: &super::Kind) -> Op {
    match kind {
        super::Kind::Input => Op::Input,
        super::Kind::Check(_) => Op::Check,
        super::Kind::Issue(_) => Op::Issue,
        super::Kind::Verify(_) => Op::Verify,
        super::Kind::Effect(_) => Op::Effect,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_page_config_and_checks_registered_cards() {
        let config: PipelineConfig = serde_json::from_value(serde_json::json!({
            "version": 1,
            "start": "input",
            "nodes": [
                {
                    "id": "input",
                    "type": "input",
                    "code": "account",
                    "edges": [{"to": "password"}]
                },
                {
                    "id": "password",
                    "type": "verify",
                    "code": "password",
                    "args": {"source": "company"}
                }
            ]
        }))
        .unwrap();
        let cards = Cards::new()
            .field(Op::Input, "account", "username", "string", false)
            .field(Op::Input, "account", "password", "string", true)
            .arg(Op::Verify, "password", "source", "string", true, false);
        let pipeline = config.compile_with(&cards).unwrap();
        let node = pipeline.nodes().find(|node| node.id == "password").unwrap();
        assert_eq!(node.args["source"], "company");
    }

    #[test]
    fn rejects_unregistered_code() {
        let config = PipelineConfig {
            version: 1,
            start: "verify".into(),
            max_steps: None,
            nodes: vec![NodeConfig {
                id: "verify".into(),
                op: Op::Verify,
                code: Some("custom.card".into()),
                args: Value::Null,
                edges: Vec::new(),
                join: Join::All,
                limit: None,
                once: false,
                timeout: None,
                retries: 0,
                idempotency: None,
            }],
        };
        assert!(config.compile_with(&Cards::new()).is_err());
    }

    #[test]
    fn rejects_node_fields_configuration() {
        let config = serde_json::from_value::<PipelineConfig>(serde_json::json!({
            "start": "input",
            "nodes": [{
                "id": "input",
                "type": "input",
                "code": "account",
                "fields": ["account", "password"]
            }]
        }));
        assert!(config.is_err());
    }

    #[test]
    fn compiles_fixed_input_and_output_fields() {
        let config: PipelineConfig = serde_json::from_value(serde_json::json!({
            "start": "input",
            "nodes": [
                {
                    "id": "input",
                    "type": "input",
                    "code": "account"
                },
                {
                    "id": "password",
                    "type": "verify",
                    "code": "password"
                }
            ]
        }))
        .unwrap();
        let cards = Cards::new()
            .field(Op::Input, "account", "account", "string", false)
            .output(Op::Verify, "password", "subject", "string", false);
        let pipeline = config.compile_with(&cards).unwrap();
        let node = pipeline.nodes().find(|node| node.id == "password").unwrap();
        assert_eq!(node.output["subject"].kind, "string");
    }

    #[test]
    fn schema_exposes_card_inputs_without_node_fields() {
        let cards = Cards::new().field(Op::Input, "account", "account", "string", false);
        let schema = cards.schema();
        let text = serde_json::to_string(&schema).unwrap();
        assert!(!text.contains("\"fields\""));
        assert_eq!(
            schema["operations"]["input"][0]["input"]["account"]["kind"],
            "string"
        );
    }
}
