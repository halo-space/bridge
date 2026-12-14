use super::{Field, Kind, Node, Output};
use crate::error::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn validate_input(fields: &BTreeMap<String, Field>, data: &Value) -> Result<()> {
    validate_fields("input", fields, data)
}

// 自动节点只读取声明的字段。保留分支中其余数据供后续节点使用。
pub(super) fn project(node: &Node, data: Option<&Value>) -> Result<Option<Value>> {
    if matches!(node.kind, Kind::Verify(_)) {
        validate_input(&node.input, data.unwrap_or(&Value::Null))?;
        return Ok(data.cloned());
    }
    if matches!(node.kind, Kind::Input) || node.input.is_empty() {
        return Ok(data.cloned());
    }
    let value = match data {
        Some(Value::Object(values)) => Value::Object(
            node.input
                .keys()
                .filter_map(|name| values.get(name).map(|v| (name.clone(), v.clone())))
                .collect(),
        ),
        None | Some(Value::Null) => Value::Object(Default::default()),
        Some(_) => return Err(Error::AuthFailed("Pipeline input must be an object".into())),
    };
    validate_input(&node.input, &value)?;
    Ok(Some(value))
}

pub(super) fn validate_output(node: &Node, output: &Output) -> Result<()> {
    match output {
        Output::Pass { data, .. } | Output::Deny { data, .. } => {
            validate_fields("output", &node.output, data)
        }
        Output::Fail { .. } => Ok(()),
    }
}

fn validate_fields(direction: &str, fields: &BTreeMap<String, Field>, data: &Value) -> Result<()> {
    if fields.is_empty() {
        return Ok(());
    }
    let object = data
        .as_object()
        .ok_or_else(|| Error::AuthFailed(format!("Pipeline {direction} must be an object")))?;
    for (name, field) in fields {
        let Some(value) = object.get(name) else {
            if field.required {
                return Err(Error::AuthFailed(format!(
                    "Pipeline {direction} is missing field: {name}"
                )));
            }
            continue;
        };
        if value.is_null() && !field.required {
            continue;
        }
        if (value.is_null() && field.kind != "null") || !matches_kind(value, &field.kind) {
            return Err(Error::AuthFailed(format!(
                "Pipeline {direction} has wrong type: {name}"
            )));
        }
    }
    if object.keys().any(|name| !fields.contains_key(name)) {
        return Err(Error::AuthFailed(format!(
            "Pipeline {direction} fields do not match"
        )));
    }
    Ok(())
}

pub(super) fn is_kind(kind: &str) -> bool {
    matches!(
        kind,
        "string" | "number" | "integer" | "boolean" | "object" | "array" | "null" | "any"
    )
}

pub(super) fn matches_kind(value: &Value, kind: &str) -> bool {
    match kind {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        "any" => true,
        _ => false,
    }
}
