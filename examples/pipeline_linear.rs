//! 演示如何提交输入并推进到下一次交互。校验结果和短信发送均由本地 Runner 模拟。
use halo::bridge::{Context, Event, Node, Output, Pipeline, Progress, Result, Runner};
use serde_json::{Value, json};

struct Demo;

impl Runner for Demo {
    async fn run(&self, _: &Node, _: &Context) -> Result<Output> {
        Ok(Output::Pass {
            routes: Vec::new(),
            data: json!({ "simulated": true }),
            identity: None,
            at: 1,
        })
    }
}

fn phone_code() -> Pipeline {
    Pipeline::new(
        "phone",
        vec![
            // 先收集手机号，生成滑块，等待用户操作。
            Node::input("phone", vec!["phone".into()]).edge(None::<String>, "slider"),
            Node::issue("slider", "captcha.slider").edge(None::<String>, "answer"),
            Node::input(
                "answer",
                vec!["id".into(), "captcha_type".into(), "offset_x".into()],
            )
            .edge(None::<String>, "captcha"),
            // 校验通过后才能签发并发送短信。
            Node::verify("captcha", "captcha.slider").edge(None::<String>, "issue"),
            Node::issue("issue", "sms").edge(None::<String>, "send"),
            Node::effect("send", "sms.send").edge(None::<String>, "code"),
            // 用户输入短信验证码后，由校验节点完成登录。
            Node::input("code", vec!["code".into()]).edge(None::<String>, "sms"),
            Node::verify("sms", "sms"),
        ],
    )
}

fn password_totp() -> Pipeline {
    Pipeline::new(
        "login",
        vec![
            // 输入和验证是两个步骤。密码通过后才要求动态码。
            Node::input("login", vec!["account".into(), "password".into()])
                .edge(None::<String>, "password"),
            Node::verify("password", "password").edge(None::<String>, "code"),
            Node::input("code", vec!["code".into()]).edge(None::<String>, "totp"),
            Node::verify("totp", "totp").edge(None::<String>, "audit"),
            Node::effect("audit", "audit"),
        ],
    )
}

async fn simulate(pipeline: Pipeline, inputs: &[(&str, Value)]) -> Result<()> {
    let (mut run, mut progress) = pipeline.start(Context::default())?;
    for &(node, ref data) in inputs {
        // 只在 Pipeline 请求该节点的输入时提交，随后自动运行到下一个输入点。
        assert!(matches!(&progress, Progress::Need{node:id,..} if id==node));
        pipeline.resume(
            &mut run,
            Event::Input {
                node: node.into(),
                data: data.clone(),
                at: 1,
            },
        )?;
        progress = pipeline.run(&mut run, &Demo).await?;
    }
    assert_eq!(progress, Progress::Done);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    simulate(
        phone_code(),
        &[
            ("phone", json!({"phone":"13800138000"})),
            (
                "answer",
                json!({"id":"sample","captcha_type":"slider","offset_x":123}),
            ),
            ("code", json!({"code":"123456"})),
        ],
    )
    .await?;
    simulate(
        password_totp(),
        &[
            ("login", json!({"account":"alice","password":"demo"})),
            ("code", json!({"code":"123456"})),
        ],
    )
    .await?;
    println!("滑块加短信、密码加 TOTP 两个模拟流程均已完成");
    Ok(())
}
