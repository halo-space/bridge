// 只约束 Services 自己执行的节点。自定义 Runner 仍可声明自己的字段。
use super::{Action, Kind, Node};
use crate::pipeline::Field;
use std::collections::BTreeMap;

type Fields = BTreeMap<String, Field>;
type Shape<'a> = &'a [(&'a str, &'a str)];

const AUTH: Shape = &[("authenticated", "boolean"), ("subject", "string")];
const CODE: Shape = &[
    ("channel", "string"),
    ("target", "string"),
    ("code_key", "string"),
    ("scene", "string"),
    ("ttl", "integer"),
];

fn compatible(field: &Field, kind: &str) -> bool {
    field.kind == "any" || field.kind == kind || (field.kind == "number" && kind == "integer")
}

fn matches(fields: &Fields, required: Shape, extra: Shape) -> bool {
    // 未声明字段时，允许手工构造的图在运行期提供数据。
    fields.is_empty()
        || (required.iter().all(|(key, kind)| {
            fields
                .get(*key)
                .is_some_and(|f| f.required && compatible(f, kind))
        }) && fields.iter().all(|(key, f)| {
            required
                .iter()
                .chain(extra)
                .any(|(k, kind)| key == k && compatible(f, kind))
        }))
}

pub(super) fn supports(node: &Node, action: Action) -> bool {
    if node.input.is_empty() && node.output.is_empty() {
        return true;
    }
    let input = &node.input;
    let output = |shape: Shape| matches(&node.output, shape, &[]);
    match (&node.kind, action) {
        (_, Action::Risk) => {
            matches(input, &[("context", "object"), ("history", "object")], &[])
                && output(&[
                    ("score", "integer"),
                    ("decision", "string"),
                    ("risk_factors", "array"),
                    ("evaluated_at", "integer"),
                ])
        }
        (_, Action::Check) => node.output.is_empty(),
        (Kind::Verify(code), _) => match code.as_str() {
            "password" | "account.password" | "email.password" | "phone.password" => {
                let account = code.strip_suffix(".password").unwrap_or("account");
                matches(input, &[(account, "string"), ("password", "string")], &[]) && output(AUTH)
            }
            "sms" | "email" => {
                let key = if code == "sms" { "phone" } else { "email" };
                matches(
                    input,
                    &[(key, "string"), ("code", "string")],
                    &[("scene", "string")],
                ) && output(AUTH)
            }
            "totp" => {
                matches(input, &[("code", "string")], &[("account", "string")]) && output(AUTH)
            }
            "device" => {
                matches(
                    input,
                    &[
                        ("device_id", "string"),
                        ("nonce", "string"),
                        ("at", "integer"),
                        ("signature", "string"),
                    ],
                    &[],
                ) && output(&[("verified", "boolean"), ("device_id", "string")])
            }
            "passkey" => {
                let credential = if input.contains_key("credential") {
                    "credential"
                } else {
                    "input"
                };
                matches(
                    input,
                    &[
                        (credential, "string"),
                        ("state", "string"),
                        ("state_key", "string"),
                    ],
                    &[],
                ) && output(&[
                    ("verified", "boolean"),
                    ("credential_id", "string"),
                    ("counter", "integer"),
                    ("user_verified", "boolean"),
                ])
            }
            _ => captcha(input, code) && output(&[("token", "string")]),
        },
        (Kind::Issue(code), _) => match code.as_str() {
            "sms" | "email" => {
                let key = if code == "sms" { "phone" } else { "email" };
                matches(input, &[(key, "string")], &[]) && output(CODE)
            }
            "device" => {
                matches(input, &[("device_id", "string")], &[])
                    && output(&[
                        ("device_id", "string"),
                        ("nonce", "string"),
                        ("expires_in", "integer"),
                    ])
            }
            "passkey" => {
                matches(
                    input,
                    &[
                        ("subject", "string"),
                        ("name", "string"),
                        ("display_name", "string"),
                    ],
                    &[],
                ) && output(&[
                    ("mode", "string"),
                    ("options", "object"),
                    ("state", "string"),
                ])
            }
            _ => output(&[("challenge", "object")]),
        },
        (_, Action::Sms | Action::Mail) => {
            matches(input, &[("target", "string"), ("code_key", "string")], CODE)
                && output(&[
                    ("sent", "boolean"),
                    ("simulated", "boolean"),
                    ("channel", "string"),
                    ("target", "string"),
                    ("scene", "string"),
                ])
        }
        (_, Action::Audit) => output(&[("recorded", "boolean"), ("event_id", "string")]),
        _ => false,
    }
}

fn captcha(input: &Fields, code: &str) -> bool {
    let answers = [
        ("text", "string"),
        ("offset_x", "integer"),
        ("angle", "integer"),
        ("points", "array"),
    ];
    let answer = match code {
        "captcha.image" => "text",
        "captcha.slider" => "offset_x",
        "captcha.rotate" => "angle",
        "captcha.click" => "points",
        "captcha" => {
            return input.is_empty()
                || (answers.iter().all(|(name, _)| input.contains_key(*name))
                    && matches(
                        input,
                        &[("id", "string"), ("captcha_type", "string")],
                        &answers,
                    ));
        }
        _ => return false,
    };
    matches(
        input,
        &[("id", "string"), ("captcha_type", "string")],
        &answers,
    ) && (input.is_empty() || input.get(answer).is_some_and(|f| f.required))
}
