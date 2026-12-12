use super::contract::validate_input;
use super::model::check_value;
use super::run::clean;
use super::*;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use uuid::Uuid;

const DEFAULT_MAX_STEPS: u32 = 128;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pipeline {
    pub(super) start: String,
    pub(super) nodes: BTreeMap<String, Node>,
    #[serde(skip)]
    pub(super) parents: std::sync::OnceLock<BTreeMap<String, Vec<String>>>,
    #[serde(skip)]
    pub(super) cycles: std::sync::OnceLock<BTreeMap<String, usize>>,
    #[serde(skip)]
    fingerprint: std::sync::OnceLock<String>,
    pub(super) max_steps: u32,
    #[serde(default)]
    config_version: u16,
    #[serde(default)]
    config_hash: Option<String>,
    #[serde(default)]
    pub(super) invalid: Option<String>,
}

impl Pipeline {
    pub fn new(start: impl Into<String>, nodes: Vec<Node>) -> Self {
        let mut invalid = None;
        let mut mapped = BTreeMap::new();
        for node in nodes {
            if mapped.contains_key(&node.id) && invalid.is_none() {
                invalid = Some(format!("Pipeline node id is duplicated: {}", node.id));
            }
            mapped.insert(node.id.clone(), node);
        }
        Self {
            start: start.into(),
            nodes: mapped,
            parents: Default::default(),
            cycles: Default::default(),
            fingerprint: Default::default(),
            max_steps: DEFAULT_MAX_STEPS,
            config_version: 0,
            config_hash: None,
            invalid,
        }
    }

    pub fn from_config(config: PipelineConfig, cards: &Cards) -> Result<Self> {
        config.compile_with(cards)
    }

    pub(crate) fn stamp(mut self, version: u16, hash: String) -> Self {
        self.fingerprint.take();
        self.config_version = version;
        self.config_hash = Some(hash);
        self
    }

    pub fn max_steps(mut self, max_steps: u32) -> Self {
        self.max_steps = max_steps;
        self.cycles.take();
        self.fingerprint.take();
        self
    }

    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.nodes.values()
    }

    fn hash(&self) -> Result<&str> {
        if let Some(hash) = self.fingerprint.get() {
            return Ok(hash);
        }
        let hash = config::digest(self)?;
        Ok(self.fingerprint.get_or_init(|| hash))
    }

    pub(super) fn ensure(&self, run: &Run) -> Result<()> {
        self.validate()?;
        if run.run_id.trim().is_empty() || run.run_id.len() > 128 {
            return Err(Error::AuthFailed("Invalid Pipeline Run ID".into()));
        }
        if run.pipeline_version != self.config_version
            || run.pipeline_hash.as_deref() != Some(self.hash()?)
        {
            return Err(Error::AuthFailed("Pipeline version mismatch".into()));
        }
        Ok(())
    }

    pub fn start(&self, context: Context) -> Result<(Run, Progress)> {
        self.validate()?;
        context.validate()?;
        let mut run = Run {
            run_id: Uuid::new_v4().to_string(),
            context,
            current: None,
            ready: VecDeque::new(),
            cancelled: BTreeSet::new(),
            activated: BTreeSet::new(),
            completed: BTreeSet::new(),
            arrived: BTreeMap::new(),
            failed: BTreeMap::new(),
            visits: BTreeMap::new(),
            attempts: BTreeMap::new(),
            steps: 0,
            expires_at: None,
            denied: None,
            submitted: BTreeSet::new(),
            payloads: BTreeMap::new(),
            pipeline_version: self.config_version,
            pipeline_hash: Some(self.hash()?.to_owned()),
            effects: BTreeMap::new(),
            sensitive: BTreeSet::new(),
        };
        self.schedule(&mut run, &self.start)?;
        let progress = self.advance(&mut run)?;
        Ok((run, progress))
    }

    pub fn resume(&self, run: &mut Run, event: Event) -> Result<Progress> {
        if matches!(event, Event::Input { .. }) {
            self.apply(run, event)
        } else {
            Err(Error::AuthFailed(
                "Pipeline pass/fail results must come from a Runner".into(),
            ))
        }
    }

    // 在提交输入或调用 Runner、申请外部副作用租约之前检查执行预算。
    pub(super) fn stopped(&self, run: &mut Run) -> Result<Option<Progress>> {
        self.ensure(run)?;
        if run.steps >= self.max_steps
            && run.denied.is_none()
            && let Some(id) = run.current.take()
        {
            run.denied = Some((id, "Pipeline step limit exceeded".into()));
            run.clear();
        }
        Ok(run.denied.as_ref().map(|(node, reason)| Progress::Deny {
            node: node.clone(),
            reason: reason.clone(),
        }))
    }

    pub(super) fn apply(&self, run: &mut Run, event: Event) -> Result<Progress> {
        if let Event::Input { data, .. } | Event::Pass { data, .. } = &event {
            check_value(data, 0)?;
        }
        if let Some(progress) = self.stopped(run)? {
            return Ok(progress);
        }
        let Some(current) = run.current.clone() else {
            return self.advance(run);
        };
        let node = self
            .nodes
            .get(&current)
            .ok_or_else(|| Error::Internal(format!("Pipeline node not found: {current}")))?;
        match event {
            Event::Input {
                node: event_node,
                data,
                at,
            } => {
                self.check_node(&current, &event_node)?;
                if !matches!(node.kind, Kind::Input | Kind::Verify(_)) {
                    return Err(Error::AuthFailed(format!(
                        "Pipeline node does not accept input: {current}"
                    )));
                }
                validate_input(&node.input, &data)?;
                let targets = if matches!(node.kind, Kind::Input) {
                    self.targets(node, &[])?
                } else {
                    Vec::new()
                };
                run.steps += 1;
                run.protect(&node.input, &data);
                run.context.data.insert(current.clone(), data.clone());

                run.context.evidence.push(Evidence {
                    node: current.clone(),
                    at,
                    data: clean(data.clone(), &run.sensitive),
                });
                let inherited = run.payloads.remove(&current);
                run.payloads
                    .insert(current.clone(), merge_data(inherited, data));
                if matches!(node.kind, Kind::Verify(_)) {
                    run.submitted.insert(current.clone());
                    return Ok(self.need(&current));
                }
                run.completed.insert(current.clone());
                run.current = None;
                let targets = self.activate(run, &current, targets);
                for target in targets {
                    let mut payload = run.payloads[&current].clone();
                    let next = &self.nodes[&target];
                    if matches!(next.kind, Kind::Verify(_)) {
                        project(next, &mut payload);
                        run.protect(&next.input, &payload);
                        if validate_input(&next.input, &payload).is_ok() {
                            run.submitted.insert(target.clone());
                        }
                    }
                    run.payloads.insert(target.clone(), payload.clone());
                    run.context.data.insert(target.clone(), payload);
                    self.arrive(run, &current, &target, false)?;
                }
                run.clear_completed(None);
                self.advance(run)
            }
            Event::Pass {
                node: event_node,
                routes,
                data,
                identity,
                at,
            } => {
                self.check_node(&current, &event_node)?;
                let targets = self.targets(node, &routes)?;
                run.steps += 1;
                let effect_identity = identity.clone();
                if let Some(identity) = identity {
                    if let Some(existing) = &run.context.identity {
                        if existing.provider != identity.provider
                            || existing.subject != identity.subject
                        {
                            run.denied = Some((current.clone(), "Identity mismatch".into()));
                            run.current = None;
                            return Ok(Progress::Deny {
                                node: current,
                                reason: "Identity mismatch".into(),
                            });
                        }
                    } else {
                        run.context.identity = Some(identity);
                    }
                }
                run.protect(&node.output, &data);
                let safe = clean(data.clone(), &run.sensitive);
                run.context.data.insert(current.clone(), data.clone());

                run.context.evidence.push(Evidence {
                    node: current.clone(),
                    at,
                    data: safe.clone(),
                });
                if let Some(effect_key) = node.effect_key() {
                    run.effects.insert(
                        effect_key.to_string(),
                        Effect {
                            routes: routes.clone(),
                            data: safe.clone(),
                            identity: effect_identity,
                            at,
                        },
                    );
                }
                run.submitted.remove(&current);
                run.attempts.remove(&current);
                run.completed.insert(current.clone());
                run.current = None;
                let targets = self.activate(run, &current, targets);
                for target in targets {
                    let inherited = run
                        .payloads
                        .get(&current)
                        .cloned()
                        .map(|value| clean(value, &run.sensitive));
                    let mut payload = merge_data(inherited, data.clone());
                    let next = &self.nodes[&target];
                    project(next, &mut payload);
                    run.protect(&next.input, &payload);
                    run.payloads.insert(target.clone(), payload.clone());
                    run.context.data.insert(target.clone(), payload);
                    self.arrive(run, &current, &target, false)?;
                }
                let preserve = matches!(node.kind, Kind::Issue(_)).then_some(current.as_str());
                run.clear_completed(preserve);
                self.advance(run)
            }
            Event::Fail {
                node: event_node,
                reason,
                retry,
            } => {
                self.check_node(&current, &event_node)?;
                run.steps += 1;
                run.submitted.remove(&current);
                if retry {
                    if matches!(node.kind, Kind::Verify(_)) {
                        run.context.data.remove(&current);
                        run.payloads.remove(&current);
                        run.clear_completed(None);
                    }
                    let visits = run.visits.entry(current.clone()).or_default();
                    *visits = visits.saturating_add(1);
                    if let Some(limit) = node.limit
                        && *visits > limit.max(1)
                    {
                        run.denied = Some((current.clone(), "Pipeline node limit exceeded".into()));
                        run.current = None;
                        return Ok(Progress::Deny {
                            node: current,
                            reason: "Pipeline node limit exceeded".into(),
                        });
                    }
                    return Ok(Progress::Retry {
                        node: current,
                        reason,
                    });
                }
                run.attempts.remove(&current);
                run.context.data.remove(&current);
                run.payloads.remove(&current);
                run.completed.insert(current.clone());
                run.current = None;
                let targets = node
                    .edges
                    .iter()
                    .filter(|e| e.route.is_none())
                    .map(|e| e.to.clone())
                    .collect::<Vec<_>>();
                if targets.is_empty() {
                    run.denied = Some((current.clone(), reason.clone()));
                    return Ok(Progress::Deny {
                        node: current,
                        reason,
                    });
                }
                let targets = self.activate(run, &current, targets);
                for target in targets {
                    self.arrive(run, &current, &target, true)?;
                }
                run.clear_completed(None);
                self.advance(run)
            }
        }
    }

    pub(super) fn need(&self, node_id: &str) -> Progress {
        let node = &self.nodes[node_id];
        let kind = match &node.kind {
            Kind::Input => "input".into(),
            Kind::Check(kind) => kind.clone(),
            Kind::Issue(kind) => kind.clone(),
            Kind::Verify(kind) => kind.clone(),
            Kind::Effect(kind) => kind.clone(),
        };
        Progress::Need {
            node: node_id.to_string(),
            kind,
            fields: node.input.keys().cloned().collect(),
        }
    }

    pub(super) fn evidence(&self, run: &Run, node_id: &str) -> Vec<Evidence> {
        let mut allowed = BTreeSet::new();
        let mut pending = vec![node_id.to_string()];
        while let Some(node) = pending.pop() {
            if !allowed.insert(node.clone()) {
                continue;
            }
            for source in self.incoming(&node) {
                if run.activated.contains(source) {
                    pending.push(source.clone());
                }
            }
        }
        run.context
            .evidence
            .iter()
            .filter(|item| allowed.contains(&item.node))
            .cloned()
            .collect()
    }

    fn check_node(&self, expected: &str, actual: &str) -> Result<()> {
        if expected == actual {
            Ok(())
        } else {
            Err(Error::AuthFailed(format!(
                "Pipeline node mismatch: expected {expected}, got {actual}"
            )))
        }
    }
}

fn merge_data(previous: Option<Value>, current: Value) -> Value {
    match (previous, current) {
        (Some(Value::Object(mut previous)), Value::Object(current)) => {
            previous.extend(current);
            Value::Object(previous)
        }
        (_, current) => current,
    }
}

// 保留声明过的校验输入。调用方直接提交的多余字段仍由 validate_input 拒绝。
fn project(node: &Node, payload: &mut Value) {
    if matches!(node.kind, Kind::Verify(_))
        && !node.input.is_empty()
        && let Some(values) = payload.as_object_mut()
    {
        values.retain(|key, _| node.input.contains_key(key));
    }
}
