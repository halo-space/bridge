use halo::bridge::{BoxFuture, Sender, SmsConfig, SmsSender};

struct CompanySms;

impl Sender for CompanySms {
    // 示例没有连接真实供应商，通知节点会返回 simulated=true 和 sent=false。
    fn simulated(&self) -> bool {
        true
    }

    fn send<'a>(&'a self, phone: &'a str, code: &'a str, ttl: u64) -> BoxFuture<'a> {
        Box::pin(async move {
            // 真实接入时在这里调用供应商接口。日志只记录投递结果。
            assert!(!phone.is_empty() && !code.is_empty() && ttl > 0);
            println!("模拟短信投递完成");
            Ok(())
        })
    }
}

#[tokio::main]
async fn main() -> halo::Result<()> {
    let sender = SmsSender::with(
        SmsConfig {
            enabled: true,
            ..SmsConfig::default()
        },
        CompanySms,
    );
    sender.send_code("13800138000", "123456", 300).await
}
