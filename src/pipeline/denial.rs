use super::model::check_value;
use super::run::clean;
use super::{Evidence, Kind, Node, Pipeline, Progress, Reason, Run};
use crate::error::{Error, Result};
use serde_json::Value;

impl Run {
    pub(super) fn deny(&mut self, node: String, reason: Reason) -> Progress {
        let (node, reason) = self.pending_denial.take().unwrap_or((node, reason));
        self.current = None;
        self.ready.clear();
        self.submitted.clear();
        self.clear();
        self.denied = Some((node.clone(), reason.clone()));
        Progress::Deny { node, reason }
    }
}

impl Pipeline {
    /// 明确拒绝只允许一个收尾副作用。拒绝不会进入普通分支，也不能被 Any 抵消。
    pub(super) fn reject(
        &self,
        run: &mut Run,
        node: &Node,
        reason: Reason,
        route: Option<String>,
        data: Value,
        at: i64,
    ) -> Result<Progress> {
        check_value(&data, 0)?;
        let target = route
            .as_ref()
            .and_then(|r| node.edges.iter().find(|e| e.route.as_ref() == Some(r)))
            .map(|e| &self.nodes[&e.to]);
        run.steps += 1;
        run.current = None;
        run.ready.clear();
        run.submitted.clear();
        run.attempts.remove(&node.id);
        run.completed.insert(node.id.clone());
        run.protect(&node.output, &data);
        let data = clean(data, &run.sensitive);
        run.context.data.insert(node.id.clone(), data.clone());
        run.context.evidence.push(Evidence {
            node: node.id.clone(),
            data: data.clone(),
            at,
        });
        run.clear();
        if route.is_some() && target.is_none() {
            run.deny(node.id.clone(), reason);
            return Err(Error::AuthFailed(format!(
                "Unknown denial route at node {}",
                node.id
            )));
        }
        let Some(target) = target.filter(|n| {
            matches!(n.kind, Kind::Effect(_))
                && n.edges.is_empty()
                && !run.activated.contains(&n.id)
                && !run.cancelled.contains(&n.id)
        }) else {
            return Ok(run.deny(node.id.clone(), reason));
        };
        run.pending_denial = Some((node.id.clone(), reason));
        run.activated.insert(target.id.clone());
        run.arrived
            .entry(target.id.clone())
            .or_default()
            .insert(node.id.clone());
        run.visits.insert(target.id.clone(), 1);
        run.payloads.insert(target.id.clone(), data.clone());
        run.context.data.insert(target.id.clone(), data);
        run.current = Some(target.id.clone());
        Ok(self.need(&target.id))
    }
}
