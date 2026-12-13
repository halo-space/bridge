//! 自定义密码认证只接管 password，其余节点按支持范围交给备用 Runner。
use halo::bridge::{
    Context, Event, Fallback, Identity, Kind, Node, Output, Pipeline, Progress, Reason, Runner,
};
use serde_json::json;

struct Audit;

impl Runner for Audit {
    fn supports(&self, node: &Node) -> bool {
        matches!(&node.kind, Kind::Effect(code) if code=="audit")
    }

    async fn run(&self, _: &Node, context: &Context) -> halo::Result<Output> {
        // 在此处调用应用自己的审计存储，避免记录原始密码。
        assert!(context.identity.is_some());
        Ok(Output::Pass {
            routes: vec![],
            data: json!({"audited":true}),
            identity: None,
            at: 2,
        })
    }
}

struct CompanyPassword;

impl Runner for CompanyPassword {
    fn supports(&self, node: &Node) -> bool {
        matches!(&node.kind, Kind::Verify(code) if code=="password")
    }

    async fn run(&self, node: &Node, context: &Context) -> halo::Result<Output> {
        // 本地模拟。生产中把这段替换为调用方自己的密码认证。
        let input = &context.data[&node.id];
        if input["account"] != "alice" || input["password"] != "demo" {
            return Ok(Output::Fail {
                reason: Reason::InvalidCredentials,
                retry: false,
            });
        }
        Ok(Output::Pass {
            routes: Vec::new(),
            data: json!({ "source": "company" }),
            identity: Some(Identity::new("company", "alice")),
            at: 1,
        })
    }
}

#[tokio::main]
async fn main() -> halo::Result<()> {
    let pipeline = Pipeline::new(
        "input",
        vec![
            Node::input("input", vec!["account".into(), "password".into()])
                .edge(None::<String>, "password"),
            Node::verify("password", "password").edge(None::<String>, "audit"),
            Node::effect("audit", "audit"),
        ],
    );
    let runner = Fallback::new(CompanyPassword, Audit);
    let (mut run, _) = pipeline.start(Context::default())?;
    // 输入只交一次。后续校验节点继承本次提交的字段。
    pipeline.resume(
        &mut run,
        Event::Input {
            node: "input".into(),
            data: json!({"account":"alice","password":"demo"}),
            at: 1,
        },
    )?;
    let progress = pipeline.run(&mut run, &runner).await?;
    assert_eq!(progress, Progress::Done);
    assert_eq!(run.context.data["audit"]["audited"], true);
    println!("自定义密码校验和审计均已完成");
    Ok(())
}
