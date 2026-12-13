use super::contract::validate_input;
use super::payload::merge_data;
use super::run::clean;
use super::*;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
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
            pending_denial: None,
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
            return Ok(Some(run.deny(id, Reason::StepLimit)));
        }
        Ok(run.denied.as_ref().map(|(node, reason)| Progress::Deny {
            node: node.clone(),
            reason: reason.clone(),
        }))
    }

    pub(super) fn apply(&self, run: &mut Run, mut event: Event) -> Result<Progress> {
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
        if let Event::Input { data, .. } | Event::Pass { data, .. } = &mut event {
            self.check_data(node, data)?;
        }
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
                let merged = merge_data(run.payloads.get(&current).cloned(), data.clone());
                if matches!(node.kind, Kind::Verify(_)) && data.is_object() {
                    validate_input(&node.input, &merged)?;
                } else {
                    validate_input(&node.input, &data)?;
                }
                let targets = if matches!(node.kind, Kind::Input) {
                    self.targets(node, &[])?
                } else {
                    Vec::new()
                };
                run.steps += 1;
                run.protect_input(node, &data);
                run.context.data.insert(current.clone(), data.clone());

                run.context.evidence.push(Evidence {
                    node: current.clone(),
                    at,
                    data: clean(data.clone(), &run.sensitive),
                });
                run.payloads.insert(current.clone(), merged);
                if matches!(node.kind, Kind::Verify(_)) {
                    run.submitted.insert(current.clone());
                    return Ok(self.need(&current));
                }
                run.completed.insert(current.clone());
                run.current = None;
                let targets = self.activate(run, &current, targets);
                for target in targets {
                    let payload = run.payloads[&current].clone();
                    if !self.deliver(run, &current, &target, payload, true)? {
                        break;
                    }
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
                            return Ok(run.deny(current, Reason::IdentityMismatch));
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
                    // 输入后的空检查可以把待验证的凭证直接交给校验节点。
                    let passthrough = matches!(node.kind, Kind::Check(_))
                        && data.is_null()
                        && run.arrived.get(&current).is_some_and(|parents| {
                            parents
                                .iter()
                                .any(|id| matches!(self.nodes[id].kind, Kind::Input))
                        })
                        && matches!(self.nodes[&target].kind, Kind::Verify(_));
                    let inherited = run.payloads.get(&current).cloned().map(|value| {
                        if passthrough {
                            value
                        } else {
                            clean(value, &run.sensitive)
                        }
                    });
                    let payload = merge_data(inherited, data.clone());
                    if !self.deliver(run, &current, &target, payload, passthrough)? {
                        break;
                    }
                }
                let preserve = matches!(node.kind, Kind::Issue(_)).then_some(current.as_str());
                run.clear_completed(preserve);
                if let Some((node, reason)) = run.pending_denial.take() {
                    return Ok(run.deny(node, reason));
                }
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
                        if let Some(data) = run.payloads.remove(&current) {
                            let remaining = clean(data, &run.sensitive);
                            if remaining.as_object().is_some_and(|o| !o.is_empty()) {
                                run.payloads.insert(current.clone(), remaining);
                            }
                        }
                        run.clear_completed(None);
                    }
                    // 等待限流仅占用全局步数，不消耗认证重试和节点访问次数。
                    if matches!(reason, Reason::Limited { .. }) {
                        return Ok(Progress::Retry {
                            node: current,
                            reason,
                        });
                    }
                    let visits = run.visits.entry(current.clone()).or_default();
                    if node.limit.is_some_and(|limit| *visits >= limit) {
                        return Ok(run.deny(current, Reason::NodeLimit));
                    }
                    *visits = visits.saturating_add(1);
                    let attempts = run.attempts.entry(current.clone()).or_default();
                    *attempts = attempts.saturating_add(1);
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
                run.clear_completed(None);
                if run.pending_denial.is_some()
                    || !self.alternative(run, node)?
                    || run.denied.is_some()
                {
                    return Ok(run.deny(current, reason));
                }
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
