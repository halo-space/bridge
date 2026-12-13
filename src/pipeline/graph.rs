use super::contract::is_kind;
use super::{Kind, Pipeline};
use crate::error::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
impl Pipeline {
    pub fn validate(&self) -> Result<()> {
        if self.cycles.get().is_some() {
            return Ok(());
        }
        if let Some(reason) = &self.invalid {
            return Err(Error::Internal(reason.clone()));
        }
        if self.start.trim().is_empty() || !self.nodes.contains_key(&self.start) {
            return Err(Error::Internal(format!(
                "Pipeline start node not found: {}",
                self.start
            )));
        }
        if self.max_steps == 0 {
            return Err(Error::Internal("Pipeline max steps is zero".into()));
        }
        for node in self.nodes.values() {
            if node.id.trim().is_empty() {
                return Err(Error::Internal("Pipeline node id is empty".into()));
            }
            match &node.kind {
                Kind::Input => {}
                Kind::Check(code) | Kind::Issue(code) | Kind::Verify(code) | Kind::Effect(code)
                    if code.trim().is_empty() =>
                {
                    return Err(Error::Internal(format!(
                        "Pipeline capability code is empty: {}",
                        node.id
                    )));
                }
                _ => {}
            }
            for (name, field) in node.input.iter().chain(&node.output) {
                if name.trim().is_empty() || !is_kind(&field.kind) {
                    return Err(Error::Internal(format!(
                        "Invalid pipeline field: {} -> {name}",
                        node.id
                    )));
                }
            }
            if node.limit == Some(0) {
                return Err(Error::Internal(format!(
                    "Pipeline node limit must be positive: {}",
                    node.id
                )));
            }
            if node.timeout == Some(0) {
                return Err(Error::Internal(format!(
                    "Pipeline timeout must be positive: {}",
                    node.id
                )));
            }
            if node
                .idempotency
                .as_deref()
                .is_some_and(|key| key.trim().is_empty())
            {
                return Err(Error::Internal(format!(
                    "Pipeline idempotency key is empty: {}",
                    node.id
                )));
            }
            if (node.once || node.idempotency.is_some()) && !matches!(node.kind, Kind::Effect(_)) {
                return Err(Error::Internal(format!(
                    "Pipeline once/idempotency requires an effect node: {}",
                    node.id
                )));
            }
            if matches!(node.kind, Kind::Input)
                && node.edges.iter().any(|edge| edge.route.is_some())
            {
                return Err(Error::Internal(format!(
                    "Pipeline input only supports a default edge: {}",
                    node.id
                )));
            }
            let mut routes = BTreeSet::new();
            for edge in &node.edges {
                if !self.nodes.contains_key(&edge.to) {
                    return Err(Error::Internal(format!(
                        "Pipeline edge target not found: {}",
                        edge.to
                    )));
                }
                if edge.to.trim().is_empty() {
                    return Err(Error::Internal(format!(
                        "Pipeline edge target is empty: {}",
                        node.id
                    )));
                }
                if edge
                    .route
                    .as_deref()
                    .is_some_and(|route| route.trim().is_empty())
                {
                    return Err(Error::Internal(format!(
                        "Pipeline edge route is empty: {}",
                        node.id
                    )));
                }
                if !routes.insert(edge.route.clone()) {
                    return Err(Error::Internal(format!(
                        "Pipeline edge route is duplicated: {}",
                        node.id
                    )));
                }
            }
        }
        let cycles = self.validate_cycles()?;
        let _ = self.cycles.set(cycles);
        Ok(())
    }

    pub(super) fn incoming(&self, target: &str) -> &[String] {
        self.parents
            .get_or_init(|| {
                let mut parents = BTreeMap::<String, Vec<String>>::new();
                for node in self.nodes.values() {
                    for edge in &node.edges {
                        parents
                            .entry(edge.to.clone())
                            .or_default()
                            .push(node.id.clone());
                    }
                }
                parents
            })
            .get(target)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub(super) fn same_cycle(&self, a: &str, b: &str) -> bool {
        self.cycles.get().is_some_and(|cycles| {
            cycles
                .get(a)
                .is_some_and(|group| cycles.get(b) == Some(group))
        })
    }

    // 用两次迭代遍历找出强连通分量。交叠的环也必须逐个检查所有成员的上限。
    fn validate_cycles(&self) -> Result<BTreeMap<String, usize>> {
        let mut seen = BTreeSet::new();
        let mut order = Vec::with_capacity(self.nodes.len());
        let mut stack = Vec::new();
        for root in self.nodes.keys() {
            stack.push((root.as_str(), false));
            while let Some((id, returning)) = stack.pop() {
                if returning {
                    order.push(id);
                } else if seen.insert(id) {
                    stack.push((id, true));
                    stack.extend(
                        self.nodes[id]
                            .edges
                            .iter()
                            .map(|edge| (edge.to.as_str(), false)),
                    );
                }
            }
        }

        let mut cycles = BTreeMap::new();
        let mut pending = Vec::new();
        let mut group = Vec::new();
        for root in order.into_iter().rev() {
            if !seen.remove(root) {
                continue;
            }
            group.clear();
            pending.push(root);
            while let Some(id) = pending.pop() {
                group.push(id);
                for source in self.incoming(id) {
                    if seen.remove(source.as_str()) {
                        pending.push(source);
                    }
                }
            }
            if group.len() == 1 && !self.nodes[root].edges.iter().any(|edge| edge.to == root) {
                continue;
            }
            let index = cycles.len();
            for &id in &group {
                if self.nodes[id].limit.is_none() {
                    return Err(Error::Internal(format!(
                        "Pipeline cycle requires node limit: {id}"
                    )));
                }
                cycles.insert(id.to_owned(), index);
            }
        }
        Ok(cycles)
    }
}
