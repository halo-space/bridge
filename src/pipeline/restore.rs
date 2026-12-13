use super::model::check_value;
use super::{Kind, Pipeline, Run};
use crate::error::{Error, Result};
use std::collections::BTreeSet;

const MAX_RUN_BYTES: usize = 512 * 1024;
const MAX_RUN_ITEMS: usize = 4096;

impl Pipeline {
    /// 从调用方可信短期存储恢复 Run，并校验版本、hash、节点引用、步数和过期时间。
    ///
    /// `bytes` 不应直接来自浏览器或其他不可信客户端；调用方仍需在外部存储层
    /// 设置 TTL，并在恢复后继续按本方法返回的 Run 执行。
    pub fn restore(&self, bytes: &[u8], now: i64) -> Result<Run> {
        self.validate()?;
        if bytes.len() > MAX_RUN_BYTES {
            return Err(Error::AuthFailed("Pipeline Run is too large".into()));
        }
        let run: Run = serde_json::from_slice(bytes)
            .map_err(|error| Error::AuthFailed(format!("Invalid Pipeline Run: {error}")))?;
        if run.sensitive.len() > MAX_RUN_ITEMS
            || run.ready.len() > MAX_RUN_ITEMS
            || run.cancelled.len() > MAX_RUN_ITEMS
            || run.activated.len() > MAX_RUN_ITEMS
            || run.completed.len() > MAX_RUN_ITEMS
            || run.arrived.len() > MAX_RUN_ITEMS
            || run.failed.len() > MAX_RUN_ITEMS
            || run.visits.len() > MAX_RUN_ITEMS
            || run.attempts.len() > MAX_RUN_ITEMS
            || run.submitted.len() > MAX_RUN_ITEMS
            || run.payloads.len() > MAX_RUN_ITEMS
            || run.effects.len() > MAX_RUN_ITEMS
            || run.context.data.len() > MAX_RUN_ITEMS
            || run.context.evidence.len() > MAX_RUN_ITEMS
        {
            return Err(Error::AuthFailed(
                "Pipeline Run contains too many items".into(),
            ));
        }
        self.ensure(&run)?;
        if run.has_secrets() {
            return Err(Error::AuthFailed(
                "Pipeline Run contains pending authentication material".into(),
            ));
        }
        if run.expires_at.is_some_and(|expires| expires <= now) {
            return Err(Error::AuthFailed("Pipeline Run expired".into()));
        }
        if run.steps > self.max_steps {
            return Err(Error::AuthFailed("Pipeline step limit exceeded".into()));
        }
        run.context.validate()?;
        let known = |id: &str| self.nodes.contains_key(id);
        if run.current.as_deref().is_some_and(|id| !known(id))
            || run.ready.iter().any(|id| !known(id))
            || run.activated.iter().any(|id| !known(id))
            || run.completed.iter().any(|id| !known(id))
            || run.cancelled.iter().any(|id| !known(id))
            || run
                .arrived
                .iter()
                .any(|(target, sources)| !known(target) || sources.iter().any(|id| !known(id)))
            || run
                .failed
                .iter()
                .any(|(target, sources)| !known(target) || sources.iter().any(|id| !known(id)))
            || run.visits.keys().any(|id| !known(id))
            || run.attempts.keys().any(|id| !known(id))
            || run.payloads.keys().any(|id| !known(id))
            || run.context.evidence.iter().any(|item| !known(&item.node))
            || run.denied.as_ref().is_some_and(|(id, _)| !known(id))
        {
            return Err(Error::AuthFailed(
                "Pipeline Run contains an unknown node".into(),
            ));
        }
        if let Some((source, _)) = &run.pending_denial
            && (!run.completed.contains(source)
                || !matches!(self.nodes[source].kind, Kind::Check(_))
                || !run.submitted.is_empty()
                || !run.ready.is_empty()
                || run.denied.is_some()
                || !run.current.as_ref().is_some_and(|id| {
                    let node = &self.nodes[id];
                    matches!(node.kind, Kind::Effect(_))
                        && node.edges.is_empty()
                        && run
                            .arrived
                            .get(id)
                            .is_some_and(|parents| parents.len() == 1 && parents.contains(source))
                }))
        {
            return Err(Error::AuthFailed("Invalid pending denial".into()));
        }
        let mut queued = BTreeSet::new();
        let active = |id: &String| {
            run.activated.contains(id) && !run.completed.contains(id) && !run.cancelled.contains(id)
        };
        if !run.activated.contains(&self.start)
            || !run.completed.is_subset(&run.activated)
            || !run.completed.is_disjoint(&run.cancelled)
            || run
                .current
                .iter()
                .chain(&run.ready)
                .any(|id| !active(id) || !queued.insert(id))
            || run.payloads.keys().any(|id| !run.activated.contains(id))
            || run.submitted.iter().any(|id| {
                !active(id)
                    || !run.payloads.contains_key(id)
                    || !matches!(&self.nodes[id].kind, Kind::Verify(_))
            })
        {
            return Err(Error::AuthFailed(
                "Pipeline Run contains inconsistent node state".into(),
            ));
        }
        for (target, sources) in run.arrived.iter().chain(run.failed.iter()) {
            if sources.iter().any(|source| {
                !self
                    .nodes
                    .get(source)
                    .is_some_and(|node| node.edges.iter().any(|edge| edge.to == target.as_str()))
            }) {
                return Err(Error::AuthFailed(
                    "Pipeline Run contains an invalid branch source".into(),
                ));
            }
        }
        for (node_id, visits) in &run.visits {
            let bound = self
                .nodes
                .get(node_id)
                .and_then(|node| node.limit)
                .unwrap_or(self.max_steps);
            if *visits == 0 || *visits > bound {
                return Err(Error::AuthFailed(
                    "Pipeline Run contains an invalid node visit count".into(),
                ));
            }
        }
        if run
            .attempts
            .values()
            .any(|attempts| *attempts > self.max_steps)
        {
            return Err(Error::AuthFailed(
                "Pipeline Run contains an invalid attempt count".into(),
            ));
        }
        for value in run.payloads.values() {
            check_value(value, 0)?;
        }
        for effect in run.effects.values() {
            check_value(&effect.data, 0)?;
        }
        Ok(run)
    }
}
