use super::contract::{matches_kind, validate_input};
use super::model::check_value;
use super::{Join, Kind, Node, Pipeline, Progress, Reason, Run};
use crate::error::{Error, Result};
use serde_json::Value;

// 同一路径按顺序补充数据。无输出的检查不覆盖上游输入。
pub(super) fn merge_data(previous: Option<Value>, current: Value) -> Value {
    match (previous, current) {
        (Some(previous), Value::Null) => previous,
        (Some(Value::Object(mut previous)), Value::Object(current)) => {
            previous.extend(current);
            Value::Object(previous)
        }
        (_, current) => current,
    }
}

// 并行分支没有先后顺序，同一个键出现不同值时不能按到达顺序选一个。
fn combine(previous: &Value, current: &mut Value) -> bool {
    match (previous, current) {
        (Value::Null, _) => true,
        (prev, next @ Value::Null) => {
            *next = prev.clone();
            true
        }
        (Value::Object(prev), Value::Object(next)) => {
            for (key, value) in prev {
                if next.get(key).is_some_and(|other| other != value) {
                    return false;
                }
                if !next.contains_key(key) {
                    next.insert(key.clone(), value.clone());
                }
            }
            true
        }
        (prev, next) => prev == next,
    }
}

impl Pipeline {
    // 仅 Passkey 的顶层 state 使用专用上限，其他字段仍按普通输入检查。
    pub(super) fn check_data(&self, node: &Node, data: &mut Value) -> Result<()> {
        let passkey = match &node.kind {
            Kind::Issue(code) | Kind::Verify(code) => code == "passkey",
            Kind::Input => node
                .edges
                .iter()
                .any(|e| matches!(&self.nodes[&e.to].kind,Kind::Verify(code) if code=="passkey")),
            _ => false,
        };
        if passkey
            && let Some(state) = data.get_mut("state")
            && let Some(text) = state.as_str()
        {
            if text.len() > crate::validator::passkey::DEFAULT_STATE_LIMIT {
                return Err(Error::AuthFailed(
                    "Pipeline Passkey state is too large".into(),
                ));
            }
            let saved = state.take();
            let result = check_value(data, 0);
            data["state"] = saved;
            return result;
        }
        check_value(data, 0)
    }

    pub(super) fn deliver(
        &self,
        run: &mut Run,
        from: &str,
        target: &str,
        mut payload: Value,
        submitted: bool,
    ) -> Result<bool> {
        let next = &self.nodes[target];
        let verify = matches!(next.kind, Kind::Verify(_));
        if verify
            && !next.input.is_empty()
            && let Some(values) = payload.as_object_mut()
        {
            values.retain(|key, _| next.input.contains_key(key));
        }
        if next.join == Join::All
            && run
                .arrived
                .get(target)
                .is_some_and(|sources| !sources.is_empty())
            && let Some(previous) = run.payloads.get(target)
            && !combine(previous, &mut payload)
        {
            run.deny(target.into(), Reason::ConflictingInputs);
            return Ok(false);
        }
        run.protect_input(next, &payload);
        if verify {
            let ready = if next.input.is_empty() {
                submitted
            } else {
                validate_input(&next.input, &payload).is_ok()
            };
            if ready {
                run.submitted.insert(target.into());
            } else {
                run.submitted.remove(target);
            }
        }
        run.context.data.insert(target.into(), payload.clone());
        run.payloads.insert(target.into(), payload);
        self.arrive(run, from, target, false)?;
        Ok(run.denied.is_none())
    }

    pub(super) fn request(&self, run: &Run, node: &Node) -> Progress {
        let mut progress = self.need(&node.id);
        if matches!(node.kind, Kind::Verify(_))
            && !run.submitted.contains(&node.id)
            && let Progress::Need { fields, .. } = &mut progress
        {
            let data = run.payloads.get(&node.id);
            fields.clear();
            let mut missing = |input: &Node| {
                for (name, field) in &input.input {
                    if field.required
                        && !data
                            .and_then(|v| v.get(name))
                            .is_some_and(|v| !v.is_null() && matches_kind(v, &field.kind))
                    {
                        fields.push(name.clone());
                    }
                }
            };
            if node.input.is_empty() {
                for source in run.arrived.get(&node.id).into_iter().flatten() {
                    let parent = &self.nodes[source];
                    if matches!(parent.kind, Kind::Input) {
                        missing(parent);
                    } else if matches!(parent.kind, Kind::Check(_))
                        && run.context.data.get(source).is_some_and(Value::is_null)
                    {
                        for id in run.arrived.get(source).into_iter().flatten() {
                            if matches!(self.nodes[id].kind, Kind::Input) {
                                missing(&self.nodes[id]);
                            }
                        }
                    }
                }
                fields.sort();
                fields.dedup();
            } else {
                missing(node);
            }
        }
        progress
    }
}
