use super::{Context, Error, Kind, Limits, Node, Result, Rule, Value, rejection};
use sha2::{Digest, Sha256};

pub(super) fn rule(node: &Node) -> Result<Option<Rule>> {
    let Some(args) = node.args.as_object() else {
        return Ok(None);
    };
    if !["limit", "window", "lock"]
        .iter()
        .any(|key| args.contains_key(*key))
    {
        return Ok(None);
    }
    let invalid = || Error::Internal(format!("Invalid limit rule: {}", node.id));
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    let window = args
        .get("window")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    let lock = match args.get("lock") {
        None => 0,
        Some(v) => v.as_u64().ok_or_else(invalid)?,
    };
    Ok(Some(Rule::new(limit, window).lock(lock)))
}

pub(super) struct Guard<'a, L> {
    store: &'a L,
    key: String,
    rule: Rule,
}

pub(super) async fn allow<'a, L: Limits>(
    store: Option<&'a L>,
    rule: Option<Rule>,
    node: &Node,
    context: &Context,
) -> Result<Option<Guard<'a, L>>> {
    let Some(rule) = rule else { return Ok(None) };
    let store = store.ok_or_else(|| Error::Missing("Limits".into()))?;
    let data = context.data.get(&node.id).unwrap_or(&Value::Null);
    let key = limit_key(node, context, data);
    store.allow(&key, rule).await?.enforce()?;
    Ok(Some(Guard { store, key, rule }))
}

impl<L: Limits> Guard<'_, L> {
    pub(super) async fn finish<T>(self, result: Result<T>) -> Result<T> {
        match &result {
            Ok(_) => self.store.reset(&self.key).await?,
            // 只有校验确实失败才累计次数，存储故障不计入。
            Err(error) if rejection(error).is_some() => {
                self.store.count(&self.key, self.rule).await?.enforce()?;
            }
            Err(_) => (),
        }
        result
    }
}

fn limit_key(node: &Node, context: &Context, data: &Value) -> String {
    let (op, code) = match &node.kind {
        Kind::Issue(code) => ("issue", code.as_str()),
        Kind::Verify(code) => ("verify", code.as_str()),
        Kind::Effect(code) => ("effect", code.as_str()),
        _ => unreachable!("only issue, verify and effect nodes have limit rules"),
    };
    // 同一能力的不同写法共用计数，不同操作或认证方式分别计数。
    let code = match (op, code) {
        ("verify", "account.password") => "password",
        ("effect", "sms.send") => "sms",
        ("effect", "email.send") => "email",
        _ => code,
    };
    let prefix = format!("pipeline:{op}:{code}:{}:{}", node.id.len(), node.id);
    let identity = context.identity.as_ref();
    let field = |key: &str| data.get(key).and_then(Value::as_str);
    // 与实际读取的凭证保持一致。上游传来的其他字段不参与本节点计数。
    let subject = match &node.kind {
        Kind::Effect(_) => field("target"),
        Kind::Issue(code) | Kind::Verify(code) => match code.as_str() {
            "sms" | "phone.password" => field("phone"),
            "email" | "email.password" => field("email"),
            "totp" | "passkey" if identity.is_some() => None,
            "password" | "account.password" | "totp" => field("account"),
            "device" => field("device_id"),
            "passkey" => field("subject"),
            _ => ["account", "email", "phone", "subject", "id"]
                .into_iter()
                .find_map(field),
        },
        _ => None,
    };
    // 已确认身份用来源和主体共同计数。长度前缀避免两个字段在拼接时产生歧义。
    if subject.is_none()
        && let Some(id) = identity
    {
        let digest = Sha256::new()
            .chain_update((id.provider.len() as u64).to_be_bytes())
            .chain_update(id.provider.as_bytes())
            .chain_update(id.subject.as_bytes())
            .finalize();
        return format!("{prefix}:identity:{digest:x}");
    }
    let digest = Sha256::digest(subject.unwrap_or("anonymous").as_bytes());
    format!("{prefix}:{digest:x}")
}
