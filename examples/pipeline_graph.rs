//! 模拟风险分支与汇聚。路由由服务端 Runner 决定。
use halo::bridge::{Context, Event, Join, Node, Output, Pipeline, Progress, Result, Runner};
use serde_json::json;

struct Demo {
    risk: bool,
}

impl Runner for Demo {
    async fn run(&self, node: &Node, _: &Context) -> Result<Output> {
        // 示例只模拟校验结果。真实项目应先校验凭证，再根据可信的风险判断选择路由。
        let routes = match node.id.as_str() {
            "risk" if self.risk => vec!["risk".into()],
            "risk" => vec!["normal".into()],
            "start" => vec!["password".into(), "passkey".into()],
            _ => Vec::new(),
        };
        Ok(Output::Pass {
            routes,
            data: json!({ "simulated": true }),
            identity: None,
            at: 1,
        })
    }
}

async fn risk_branch(risk: bool) -> Result<()> {
    let pipeline = Pipeline::new(
        "risk",
        vec![
            // 普通登录进入审计，高风险登录先等待 TOTP。
            Node::check("risk", "custom.risk")
                .edge(Some("normal"), "audit")
                .edge(Some("risk"), "totp"),
            Node::verify("totp", "totp").edge(None::<String>, "audit"),
            Node::effect("audit", "audit"),
        ],
    );
    let runner = Demo { risk };
    let (mut run, _) = pipeline.start(Context::default())?;
    let mut progress = pipeline.run(&mut run, &runner).await?;
    if risk {
        assert!(matches!(&progress, Progress::Need {node,..} if node=="totp"));
        pipeline.resume(
            &mut run,
            Event::Input {
                node: "totp".into(),
                data: json!({"code":"123456"}),
                at: 1,
            },
        )?;
        progress = pipeline.run(&mut run, &runner).await?;
    }
    assert_eq!(progress, Progress::Done);
    assert_eq!(run.completed.contains("totp"), risk);
    assert!(run.completed.contains("audit"));
    Ok(())
}

async fn factors(join: Join) -> Result<()> {
    let pipeline = Pipeline::new(
        "start",
        vec![
            // 同时选中两个分支。汇聚规则放在它们共同到达的节点上。
            Node::check("start", "custom.split")
                .edge(Some("password"), "password")
                .edge(Some("passkey"), "passkey"),
            Node::verify("password", "password").edge(None::<String>, "join"),
            Node::verify("passkey", "passkey").edge(None::<String>, "join"),
            Node::effect("join", "audit").join(join),
        ],
    );
    let runner = Demo { risk: false };
    let (mut run, _) = pipeline.start(Context::default())?;
    let mut progress = pipeline.run(&mut run, &runner).await?;
    for (node, data) in [
        ("password", json!({"account":"alice","password":"demo"})),
        ("passkey", json!({"credential":"demo"})),
    ] {
        // Any 在第一个成功后完成，All 还会等待第二个分支。
        if progress == Progress::Done {
            break;
        }
        assert!(matches!(&progress, Progress::Need{node:id,..} if id==node));
        pipeline.resume(
            &mut run,
            Event::Input {
                node: node.into(),
                data,
                at: 1,
            },
        )?;
        progress = pipeline.run(&mut run, &runner).await?;
    }
    assert_eq!(progress, Progress::Done);
    assert!(run.completed.contains("password"));
    assert_eq!(run.completed.contains("passkey"), join == Join::All);
    assert_eq!(run.visits["join"], 1);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    risk_branch(false).await?;
    risk_branch(true).await?;
    factors(Join::All).await?;
    factors(Join::Any).await?;
    println!("普通登录、高风险登录、All 和 Any 均已完成");
    Ok(())
}
