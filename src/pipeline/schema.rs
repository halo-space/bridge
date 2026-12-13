use super::{Card, Cards, Op};
use serde_json::{Value, json};
impl Cards {
    pub fn schema(&self) -> Value {
        let mut operations = serde_json::Map::new();
        let mut variants = Vec::new();
        for (op, cards) in &self.values {
            let (once, idempotency) = if *op == Op::Effect {
                (
                    json!({"type":"boolean"}),
                    json!({"type":"string","minLength":1}),
                )
            } else {
                (json!({"const":false}), Value::Bool(false))
            };
            let mut edges = json!({
                "type":"array",
                "items":{
                    "type":"object",
                    "properties":{
                        "route":{"type":["string","null"]},
                        "to":{"type":"string","minLength":1}
                    },
                    "required":["to"],
                    "additionalProperties":false
                }
            });
            if *op == Op::Input {
                edges["maxItems"] = json!(1);
                edges["items"]["properties"]["route"] = json!({"type":"null"});
            }
            let values = cards
                .iter()
                .map(|(code, card)| {
                    let args = self.card_schema_value(card);
                    let mut required = vec![
                        Value::String("id".into()),
                        Value::String("type".into()),
                        Value::String("code".into()),
                    ];
                    if card.args.values().any(|arg| arg.required) {
                        required.push(Value::String("args".into()));
                    }
                    variants.push(json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "minLength": 1 },
                            "type": { "const": op_name(*op) },
                            "code": { "const": code },
                            "args": args,
                            "edges": edges,
                            "join": { "enum": ["all", "any"] },
                            "limit": { "type": "integer", "minimum": 1 },
                            "once": once,
                            "timeout": { "type": "integer", "minimum": 1 },
                            "retries": { "type": "integer", "minimum": 0 },
                            "idempotency": idempotency
                        },
                        "required": required,
                        "additionalProperties": false
                    }));
                    json!({
                        "code": code,
                        "version": card.version,
                        "input": card.fields,
                        "args": card.args,
                        "output": card.output,
                        "schema": args
                    })
                })
                .collect::<Vec<_>>();
            operations.insert(op_name(*op).into(), Value::Array(values));
        }
        let items = if variants.is_empty() {
            Value::Bool(false)
        } else {
            json!({ "oneOf": variants })
        };
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "version": 1,
            "type": "object",
            "properties": {
                "version": { "type": "integer", "const": 1 },
                "start": { "type": "string", "minLength": 1 },
                "max_steps": { "type": "integer", "minimum": 1 },
                "nodes": { "type": "array", "minItems":1, "items": items }
            },
            "required": ["start", "nodes"],
            "additionalProperties": false,
            "operations": operations
        })
    }

    pub fn card_schema(&self, op: Op, code: &str) -> Option<Value> {
        self.card(op, code).map(|card| self.card_schema_value(card))
    }

    fn card_schema_value(&self, card: &Card) -> Value {
        let mut properties = serde_json::Map::new();
        let mut required = Vec::new();
        for (name, arg) in &card.args {
            let mut schema = json_type(&arg.kind);
            if arg.secret {
                schema = json!({
                    "type": "object",
                    "properties": { "$secret": { "type": "string", "minLength": 1 } },
                    "required": ["$secret"],
                    "additionalProperties": false
                });
            }
            properties.insert(name.clone(), schema);
            if arg.required {
                required.push(Value::String(name.clone()));
            }
        }
        json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        })
    }
}
fn op_name(op: Op) -> &'static str {
    match op {
        Op::Input => "input",
        Op::Check => "check",
        Op::Issue => "issue",
        Op::Verify => "verify",
        Op::Effect => "effect",
    }
}

fn json_type(kind: &str) -> Value {
    match kind {
        "string" | "number" | "integer" | "boolean" | "object" | "array" | "null" => {
            json!({ "type": kind })
        }
        "any" => json!({}),
        _ => json!({ "type": "string" }),
    }
}
