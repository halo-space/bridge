//! 只用 Users 运行密码登录，关闭默认 feature 也能运行。
//! cargo run --no-default-features --example services

use halo::bridge::{
    Algorithm, Cards, Context, Event, Op, Password, PipelineConfig, Progress, Result, Services,
    User, Users,
};
use serde_json::json;

// 示例用一个内存用户代替应用的账号表。Bridge 只读取凭证。
struct Accounts(User);

impl Users for Accounts {
    async fn find_by_username(&self, name: &str) -> Result<Option<User>> {
        Ok((self.0.username == name).then(|| self.0.clone()))
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<User>> {
        Ok((self.0.email.as_deref() == Some(email)).then(|| self.0.clone()))
    }

    async fn find_by_phone(&self, phone: &str) -> Result<Option<User>> {
        Ok((self.0.phone.as_deref() == Some(phone)).then(|| self.0.clone()))
    }
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    // 1. 模拟应用已经保存的账号和密码哈希。示例口令每次运行都不同。
    let password = uuid::Uuid::new_v4().to_string();
    let users = Accounts(User {
        subject: "user:7".into(),
        username: "alice".into(),
        email: None,
        phone: None,
        password_hash: Some(Password::hash(&password, Algorithm::Argon2id)?),
        password_algorithm: Some(Algorithm::Argon2id.code()),
        is_active: true,
    });

    // 2. 在应用启动时只注入用户查询。无需验证码存储、通知通道或审计存储。
    let services = Services::new().users(users);

    // 3. 允许页面选用密码校验。最后一个参数标记密码需要保密。
    let cards = Cards::new()
        .field(Op::Verify, "password", "account", "string", false)
        .field(Op::Verify, "password", "password", "string", true);

    // 4. 模拟读取应用保存的流程。字段由 Cards 统一提供。
    let config: PipelineConfig = serde_json::from_value(json!({
        "start": "login",
        "nodes": [{"id":"login","type":"verify","code":"password"}]
    }))?;
    let pipeline = config.compile_with(&cards)?;

    // 5. 发布前检查依赖和版本。这一步不查询账号，也不会执行认证。
    cards.run(&pipeline, &services)?;

    // 6. 每次登录新建一个 Run，等待用户提交账号和密码。
    let (mut run, step) = pipeline.start(Context::default())?;
    assert!(matches!(step, Progress::Need { .. }));
    pipeline.resume(
        &mut run,
        Event::Input {
            node: "login".into(),
            data: json!({"account":"alice","password":password}),
            at: halo::pkg::time::now(),
        },
    )?;

    // 7. 执行内置密码校验，核对流程结果和已确认的身份。
    assert_eq!(pipeline.run(&mut run, &services).await?, Progress::Done);
    assert_eq!(run.context.identity.unwrap().subject, "user:7");
    Ok(())
}
