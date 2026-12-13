use super::*;
use crate::error::{Error, Result};
use std::collections::BTreeSet;

impl Pipeline {
    pub(super) fn targets(&self, node: &Node, routes: &[String]) -> Result<Vec<String>> {
        if routes.is_empty() {
            if node.edges.is_empty() {
                return Ok(Vec::new());
            }
            return node
                .edges
                .iter()
                .find(|edge| edge.route.is_none())
                .map(|edge| vec![edge.to.clone()])
                .ok_or_else(|| {
                    Error::AuthFailed(format!("Missing default route at node {}", node.id))
                });
        }
        let requested = routes.iter().collect::<BTreeSet<_>>();
        let mut targets = Vec::new();
        let mut found = 0;
        for edge in &node.edges {
            if edge
                .route
                .as_ref()
                .is_some_and(|name| requested.contains(name))
            {
                found += 1;
                if !targets.contains(&edge.to) {
                    targets.push(edge.to.clone());
                }
            }
        }
        if found != routes.len() {
            return Err(Error::AuthFailed(format!(
                "Unknown or duplicate route at node {}",
                node.id
            )));
        }
        Ok(targets)
    }

    // 失败只沿默认边寻找可替代的路径。必经节点一旦失败，停止队列，保留原始原因。
    pub(super) fn alternative(&self, run: &mut Run, node: &Node) -> Result<bool> {
        let mut from = node;
        let mut seen = BTreeSet::new();
        while let Some(edge) = from.edges.iter().find(|e| e.route.is_none()) {
            if !seen.insert(&from.id) {
                break;
            }
            let target = &self.nodes[&edge.to];
            if target.join == Join::Any {
                if !self
                    .activate(run, &from.id, vec![edge.to.clone()])
                    .is_empty()
                {
                    self.arrive(run, &from.id, &edge.to, true)?;
                }
                return Ok(true);
            }
            if self.incoming(&target.id).len() != 1 {
                break;
            }
            from = target;
        }
        Ok(false)
    }

    // 先登记同一次分派的所有目标，避免排在前面的汇聚点看不到其他分支。
    pub(super) fn activate(
        &self,
        run: &mut Run,
        from: &str,
        mut targets: Vec<String>,
    ) -> Vec<String> {
        // 共享分支还有其他任务，无法整体取消。它晚到时不要覆盖 Any 首次成功的结果。
        targets.retain(|target| {
            !run.cancelled.contains(target)
                && (self.nodes[target].join != Join::Any
                    || run.arrived.get(target).is_none_or(BTreeSet::is_empty)
                    || (self.same_cycle(target, from) && returns_to(run, from, target)))
        });
        for target in &targets {
            if run.completed.remove(target) {
                run.arrived.remove(target);
                run.failed.remove(target);
            }
            run.activated.insert(target.clone());
        }
        targets
    }

    pub(super) fn arrive(
        &self,
        run: &mut Run,
        from: &str,
        target: &str,
        failed: bool,
    ) -> Result<()> {
        if run.cancelled.contains(target) {
            return Ok(());
        }
        let entries = if failed {
            &mut run.failed
        } else {
            &mut run.arrived
        };
        entries
            .entry(target.to_owned())
            .or_default()
            .insert(from.to_owned());
        self.schedule(run, target)
    }

    // 未执行的分支可能要经过多个中间节点才到达这里。遇到已完成的节点就停止，
    // 避免把条件分支中未选中的路径也计入汇聚。
    fn pending(&self, run: &Run, target: &str) -> bool {
        if self.incoming(target).len() < 2 {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut queue = vec![target];
        while let Some(id) = queue.pop() {
            if !seen.insert(id) {
                continue;
            }
            for source in self.incoming(id) {
                if source == target
                    || self.same_cycle(target, source)
                    || run.completed.contains(source)
                    || run.cancelled.contains(source)
                {
                    continue;
                }
                if run.activated.contains(source) {
                    return true;
                }
                queue.push(source.as_str());
            }
        }
        false
    }

    // 只撤销专门通向已满足 Any 的分支，保留还通向其他节点的共享路径。
    fn cancel_others(&self, run: &mut Run, target: &str) {
        let mut queue = vec![target];
        while let Some(id) = queue.pop() {
            for source in self.incoming(id) {
                if source == target
                    || self.same_cycle(target, source)
                    || run.completed.contains(source)
                    || run.cancelled.contains(source)
                {
                    continue;
                }
                if self.nodes[source]
                    .edges
                    .iter()
                    .all(|e| e.to == target || run.cancelled.contains(&e.to))
                {
                    run.cancelled.insert(source.clone());
                    run.ready.retain(|id| id != source);
                    run.submitted.remove(source);
                    run.payloads.remove(source);
                    run.context.data.remove(source);
                    queue.push(source);
                }
            }
        }
    }

    pub(super) fn schedule(&self, run: &mut Run, id: &str) -> Result<()> {
        if run.cancelled.contains(id)
            || run.current.as_deref() == Some(id)
            || run.ready.iter().any(|key| key == id)
        {
            return Ok(());
        }
        let node = self
            .nodes
            .get(id)
            .ok_or_else(|| Error::Internal(format!("Pipeline node not found: {id}")))?;
        run.activated.insert(id.into());
        if run.steps != 0 {
            let success = run
                .arrived
                .get(id)
                .is_some_and(|arrivals| !arrivals.is_empty());
            let failed = run
                .failed
                .get(id)
                .is_some_and(|failures| !failures.is_empty());
            if node.join == Join::Any && success {
                self.cancel_others(run, id);
            } else if self.pending(run, id) || (failed && node.join == Join::All) {
                return Ok(());
            } else if !success {
                if failed {
                    run.deny(id.into(), Reason::AllFailed);
                }
                return Ok(());
            }
        }
        let visits = run.visits.entry(id.into()).or_default();
        if node.limit.is_some_and(|limit| *visits >= limit) {
            run.deny(id.into(), Reason::NodeLimit);
            return Ok(());
        }
        *visits = visits.saturating_add(1);
        run.ready.push_back(id.into());
        Ok(())
    }

    pub(super) fn advance(&self, run: &mut Run) -> Result<Progress> {
        if let Some((node, reason)) = run.denied.clone() {
            return Ok(Progress::Deny { node, reason });
        }
        if let Some(current) = &run.current {
            return Ok(self.request(run, &self.nodes[current]));
        }
        // 条件分支选择了旁路时，等待中的汇聚点可能已经不再有其他上游。
        if run.ready.is_empty() {
            let waiting = run
                .activated
                .iter()
                .filter(|id| !run.completed.contains(*id) && !run.cancelled.contains(*id))
                .cloned()
                .collect::<Vec<_>>();
            for id in &waiting {
                self.schedule(run, id)?;
                if run.denied.is_some() {
                    break;
                }
            }
            if let Some((node, reason)) = run.denied.clone() {
                return Ok(Progress::Deny { node, reason });
            }
            if run.ready.is_empty() && !waiting.is_empty() {
                let node = waiting[0].clone();
                return Ok(run.deny(node, Reason::NoBranch));
            }
        }
        if let Some(id) = run.ready.pop_front() {
            let progress = self.request(run, &self.nodes[&id]);
            run.current = Some(id);
            return Ok(progress);
        }
        Ok(Progress::Done)
    }
}

// 只沿本轮已经走过的路径判断回边，避免把带次数上限的普通分支误当成循环。
fn returns_to(run: &Run, from: &str, target: &str) -> bool {
    let mut visited = BTreeSet::new();
    let mut pending = vec![from];
    while let Some(node) = pending.pop() {
        if node == target {
            return true;
        }
        if visited.insert(node)
            && let Some(sources) = run.arrived.get(node)
        {
            pending.extend(sources.iter().map(String::as_str));
        }
    }
    false
}
