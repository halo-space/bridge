//! 逐步执行示例。调用方收集输入，Runner 校验，Pipeline 决定下一步。
use halo::bridge::{
    Context, Event, Identity, Node, Output, Pipeline, Progress, Reason, Result, Runner,
};
use serde_json::json;

struct Demo;

impl Runner for Demo {
    async fn run(&self, node: &Node, context: &Context) -> Result<Output> {
        // 仅供演示。实际项目应从自己的存储读取并核对凭证。
        let input = &context.data[&node.id];
        if input["account"] != "alice" || input["password"] != "demo" {
            return Ok(Output::Fail {
                reason: Reason::InvalidCredentials,
                retry: false,
            });
        }
        Ok(Output::Pass {
            routes: Vec::new(),
            data: json!({"verified":true}),
            identity: Some(Identity::new("demo", "alice")),
            at: 1,
        })
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let pipeline = Pipeline::new(
        "login",
        vec![
            Node::input("login", vec!["account".into(), "password".into()])
                .edge(None::<String>, "verify"),
            Node::verify("verify", "password"),
        ],
    );
    for password in ["demo", "wrong"] {
        let (mut run, _) = pipeline.start(Context::default())?;
        // 用户只提交输入，不能直接提交认证成功事件。
        pipeline.resume(
            &mut run,
            Event::Input {
                node: "login".into(),
                data: json!({"account":"alice","password":password}),
                at: 1,
            },
        )?;
        let result = pipeline.execute(&mut run, &Demo).await?;
        if password == "demo" {
            assert_eq!(result, Progress::Done);
            assert!(run.context.identity.is_some());
        } else {
            assert!(matches!(result, Progress::Deny { .. }));
            assert!(run.context.identity.is_none());
        }
    }
    println!("已验证成功与拒绝两条路径");
    Ok(())
}
