# bridge 使用手册

本文说明如何把 `halo-bridge` 接入登录系统。Bridge 负责认证协议、凭证签发与校验，以及 Pipeline 执行。应用负责数据库、Redis、HTTP 路由和用户查询。

## 升级到 0.7.0

从 0.6 系列升级时，将依赖版本改为 `0.7`。继续使用 0.6.0 时请查阅 [0.6.0 使用手册](https://github.com/halo-space/bridge/blob/77206f61b4963bb1ccd21910c0be48073b0c8cf7/USAGE.md)。升级应用前先让旧流程执行完，或者提示用户重新开始登录。不要混用新旧版本的运行状态。

1. `Runner`、`Effects`、`Resolve` 和存储接口返回的 Future 需要满足 `Send`。调用方仍可用原生 `async fn` 实现。若编译器提示某个值无法在线程间移动，检查是否持有跨越 `.await` 的非 Send 锁守卫或引用。
2. 已经确认身份的 TOTP、Passkey 入口用 `cards.run_with(&pipeline, &services, &context)` 预检。已完成节点的结果从 `run.context.data` 读取。检查、签发和执行节点会校验声明的输入，未提供必填字段会停止执行。
3. `Passkey` 和 `Device` 存储增加 `provider`。用原始绑定记录补齐来源，无法确定时由应用安排重新绑定。旧的 Passkey 注册和认证请求需要重新开始。`issuer::Passkey::issue` 和 `Device::new` 用 `&Identity` 传递凭证所有者。`Passkeys::save` 只接收完整凭证，`Passkeys::list` 按 `&Identity` 查询。
4. 限流键增加操作和能力码。升级前请迁移旧计数和锁定记录，或等它们过期。两次独立登录即使都使用 `.idempotency("notice")`，也会各自发送一次通知。如需跨流程去重，由应用实现 `Effects::key`，为同一业务操作返回相同的键。等现有发送任务结束后再切换键格式。
5. `Services::code` 只设置短信和邮件验证码。此前用它修改人机校验通过凭证或设备随机数有效期的应用，请分别调用 `captcha_ttl` 和 `device_ttl`。
6. OIDC 刷新只保留原令牌范围与当前客户端允许范围的交集。原有范围全部被移除时返回 `Error::InvalidClient`。应用可以提示用户重新授权。

## 升级到 0.6.0

从 0.5 系列升级时，将依赖版本改为 `0.6`，并按使用的功能逐项调整。仍在使用 0.4 系列的应用，请一并查看[旧版接口迁移说明](#从-04-系列升级)。

1. 对 `Output` 做穷举匹配时增加 `Output::Deny { .. }`。它只供检查节点终止整次登录。普通密码错误仍返回 `Output::Fail`。
2. 使用 `pipeline.start(...)` 创建运行状态。直接构造 `Run` 时需要增加 `pending_denial: None`。旧记录缺少此字段会按 `None` 读取。已进入拒绝审计的流程必须由新版本执行完，部署期间请避免不同版本交替恢复同一个 Run。
3. 如果给短信或邮件发送节点声明了固定输出，加入布尔字段 `simulated`。自定义测试发送器需实现 `simulated()` 并返回 `true`。真实发送器可以保留默认值。
4. 将 `Limits::allow` 改为 `async fn allow(&self, key: &str, rule: Rule) -> Result<Decision>`。`allow` 和 `count` 都返回 `Allow`、`Limited` 或 `Locked`。原先用布尔值或 `Decision::Deny` 的地方，需要明确区分短时限流和认证方式锁定。
5. `Output`、`Event`、`Progress` 和 `Run` 的失败原因已从字符串改成 `Reason`。自定义原因使用 `Reason::Custom("company_policy".into())`。旧版已保存的字符串拒绝原因无法按新结构读取，请让旧流程在原版本结束，或让用户重新发起登录。
6. 删除 `Level` 和 `AuthResult.level` 后，构造函数改为 `AuthResult::new(identity, method)`。原来的 `Method::Code` 分为 `Method::Sms` 和 `Method::Email`，序列化值分别为 `sms` 和 `email`。迁移历史记录时请根据原来的验证码通道判断，单独一个 `code` 无法区分两者。
7. 构造 `TotpBinding` 时填写 `config`。旧绑定若使用原默认值，迁移时填写 `Config::default()`。已有自定义绑定要填入当时扫码使用的算法、位数和周期。`issuer::Totp::uri` 和 `Totp::generate_otpauth_uri` 的最后一个参数也改为这份配置。扫码标签中的服务名称和账号不能为空，也不能包含冒号。
8. `Config` 已移除 `window`。把原先的时间容差传给 `verifier::Totp::default().window(n)`，再通过实例方法 `check` 或 `Services::totp` 使用。详见[第 5.3 节](#53-totp-绑定与登录)。
9. 把七个位置参数改成 `Services::new()` 后按需调用 `.users(...)`、`.secrets(...)` 等方法。原来交给 `Notify` 的两个发送器可以分别传给 `.sms(...)` 和 `.mail(...)`。直接访问存储字段或 `Notify::sms()`、`Notify::mailer()` 的代码需处理 `Option`。设置校验器、风险引擎、验证码有效期等参数请用链式方法。
10. 配置了内置节点的限流规则就必须注入可用的 `Limits`。`Noop` 和未注入都会报错。调用方对 `Error` 做穷举匹配时增加 `Error::Missing(detail)`，配置页面可以按行展示缺少的依赖。已有自定义 Runner 可以继续实现 `supports`，默认的 `validate` 会调用它。
11. `Claims` 新增可选的 `provider`。直接构造结构体时按需补上 `provider: None`。该名称已保留，即使未开启来源，也不能通过自定义声明写入。若以前用同名字段表示其他含义，请在升级验签服务前让旧令牌到期或完成迁移。即使签发器未开启来源，验签时也会把旧令牌中的非空字符串读作来源。空白字符串、数字和对象会导致验签失败。见[应用 Token 示例](#101-token)。
12. 第三方登录统一用 `exchange()` 获取身份，需要资料时用 `profile()`。删除原来分别换取 Profile 或 JSON 的长方法名。飞书换码只传授权码。原来用 `provider.profile(&claims)` 转换 OIDC 声明的调用方，请在验签后用 `provider.identity(&claims)`，或直接使用 `verify_id()` 返回的资料。
13. 详细资料默认不保留原文，需要时在身份源实例上调用 `.with_raw()`。直接构造 `oidc::Profile` 时补充可选的 `avatar`、`raw`。外部 OIDC 的 `Discovery` 序列化结果现在包含公钥，取出旧缓存后应重新加载。见[第三方登录](#72-第三方登录)和[配置复用](#74-复用外部-oidc-配置和公钥)。
14. 用已确认的身份执行 TOTP 等步骤时，频控键现在同时包含身份来源和主体的摘要。GitHub 和微信返回相同的用户编号时会分开计数。升级前请安排旧计数和锁定记录的过渡，Bridge 不迁移调用方的存储。用账号直接登录时仍按输入的账号计数。

## 1. 安装

包名是 `halo-bridge`，Rust 代码中的库名是 `halo`。以下示例使用 0.7 系列。

```toml
[dependencies]
# 包名是 halo-bridge，Rust 代码中的库名是 halo。
halo = { package = "halo-bridge", version = "0.7" }
```

业务代码通常从统一入口导入 bridge 的公共类型：

```rust
// 导入 bridge 对外暴露的 Pipeline、Store、Runner 和认证模型。
use halo::bridge::*;
```

默认启用完整能力。如果只需要核心 Pipeline 和密码能力，可以关闭默认 feature：

```toml
[dependencies]
# 关闭默认 full feature，只编译核心能力。
halo = { package = "halo-bridge", version = "0.7", default-features = false }
```

可选 feature 是 `mail`、`sms`、`social`、`enterprise`、`passkey` 和 `oidc`，`full` 会一次启用全部能力。`oidc` 只增加外部 OIDC Provider 的 HTTP 交换和 Discovery/JWKS 读取；服务端授权码、TokenResponse 和 PKCE 核心不依赖这个 feature。

关闭默认 feature 后，未启用的模块不会参与编译；例如没有 `sms` feature 时，短信 sender 类型不可用。

本地联调时，与 bridge 同级的应用可以使用路径依赖。下面两行任选一行，替换上面的版本依赖。

```toml
[dependencies]
# 只用内置密码、TOTP、人机验证码、验证码签发与校验，或接入自定义 Runner。
halo = { package = "halo-bridge", path = "../bridge", default-features = false }

# 如果还要调用内置短信发送器，改用下面这一行。只发邮件时将 sms 换成 mail。
# halo = { package = "halo-bridge", path = "../bridge", default-features = false, features = ["sms"] }
```

### 从 0.4 系列升级

从 0.4 系列升级时，请先按下表更新导入路径和调用代码，再依次查看 [0.6.0](#升级到-060) 和 [0.7.0](#升级到-070) 的迁移说明。旧名称没有兼容别名。

| 用途 | 当前接口 |
| --- | --- |
| 社交登录 | 从 `halo::bridge::factor::social` 导入 `Github`、`Google`、`Wechat`、`Feishu`。配置分别使用 `github::Config`、`google::Config`、`wechat::Config`、`feishu::Config`。`exchange()` 返回 `Identity`，`profile()` 返回详细资料 |
| 企业身份源 | 从 `halo::bridge::factor::enterprise` 导入 `Wecom`、`Dingtalk` 和对应模块。配置使用 `wecom::Config`、`dingtalk::Config`、`ldap::Config`、`saml::Config` |
| 验证码和邮件链接 | 从 `halo::bridge` 导入 `captcha`、`magic`。使用 `captcha::Kind`、`captcha::Puzzle`、`captcha::Answer`、`magic::Config` 和 `magic::Payload` |
| Token | 传入 `User` 时使用 `Token::issue` 或 `Token::issue_with_claims`。传入 `Identity` 时使用 `Token::issue_identity`，需要保留来源时在签发器上调用 `.with_provider()` |
| 时间设置 | `magic::Config.ttl`、`Rules.reauth`、`rules::lockout::Policy.lockout` 和节点 `timeout` 的单位都是秒 |
| 汇聚 | Rust 代码使用 `Join::All`、`Join::Any`，序列化后的 JSON 使用 `"all"`、`"any"` |

`Card.fields` 仍表示该能力声明的字段。`validator::issuer::Code::code(6)` 仍只生成六位数字。需要把验证码写入短期存储时调用 `Code::issue`。

升级时，先按新格式编译配置，再用 `cards.run(&pipeline, &runner)` 检查能力和版本。已经保存的 `Run` 只能由匹配的 Pipeline 恢复。滚动升级时可以让旧实例完成已开始的登录，或者让用户重新开始。不要修改已保存的校验值来绕过版本检查。

## 2. 先明确边界

bridge 是认证能力库，不是完整的账号中心。它不会自动创建用户、自动添加 MFA，也不会替调用方决定登录步骤。

| bridge 负责 | 调用方负责 |
| --- | --- |
| 密码、验证码、TOTP、Passkey、Device、OIDC、社交和企业协议 | 用户、账号、租户、应用和组织数据 |
| issuer、sender、verifier 和可选的 `Services` | `Users`、`Clients`、`Factors`、`Passkeys`、`Devices`、`Secrets`、`Events` 的实际存储 |
| Pipeline 图、状态、路由、分支、重试、拒绝和暂停恢复 | Pipeline 配置保存、发布、版本管理和登录请求加载 |
| `Identity`、Token、审计事件等标准模型 | HTTP 路由、登录页面、业务账号绑定和最终应用会话 |
| Store、Runner、Effects 等扩展契约 | 数据库、缓存、跨进程原子操作、异步超时和通知配置 |

调用方还要负责业务安全边界：

- 将租户、应用或平台编码进自己的存储 Key。
- 查询 Device、Passkey、验证码和临时凭证时校验业务归属。
- 为 Magic Link 的 `redirect_to` 配置允许域名和路径。
- 决定认证完成后签发什么应用 Token，或如何建立 Session。
- 在自己的请求层限制登录运行状态的 TTL。

## 3. 这些模块分别做什么

### 3.1 Pipeline

Pipeline 是登录流程。你可以把它理解为一串可连接的步骤，例如“输入手机号 → 检查滑块 → 发送短信 → 检查短信验证码”。它负责步骤顺序、分支、重试和当前进度，不负责查询用户表，也不负责选择短信供应商。

### 3.2 生成、发送和检查

- `issuer`：生成登录过程中临时使用的内容，例如验证码题目、Passkey 浏览器验证请求和一次性链接。
- `sender`：把已经生成的验证码发送到短信或邮箱。
- `verifier`：检查用户提交的验证码、TOTP、Passkey 或协议参数是否正确。

同名能力通过模块路径区分，例如使用 `validator::issuer::Captcha` 生成验证码题目，使用 `validator::verifier::Captcha` 检查用户答案；`issuer::Passkey` 负责发起浏览器流程，`verifier::Passkey` 负责完成校验。

例如手机号登录通常拆成：

```text
手机号输入
  → 人机校验 verifier
  → 验证码 issuer
  → 短信 sender
  → 验证码 verifier
```

这里的箭头表示节点之间的执行顺序：用户输入由调用方提交，Pipeline 再把数据传给下一个节点；每个节点的具体实现由 issuer、sender 或 verifier 完成。

### 3.3 配置、默认执行器和自定义执行器

- `Cards` 是页面配置允许使用的能力清单。它描述某个能力是否存在、需要哪些参数以及参数类型。
- `Services` 是 bridge 提供的默认执行器。它把 `password`、`totp`、`sms`、`sms.send` 等能力连接到具体实现。
- `Runner` 是一次节点执行器。调用方可以实现自己的 Runner，接入自己的用户系统、风控系统或通知服务。
- `Fallback` 可以把两个 Runner 组合起来：先调用自定义 Runner，自定义 Runner 表示“不处理”时再使用默认 Services。

应用启动时组装 `Services` 和 `Cards`，发布时用实际的 Runner 预检流程。登录时应用选择已发布的流程，每次创建独立的 `Run`。内置能力表在进程内复用，不保存用户数据。

## 4. 推荐接入顺序

### 第一步：实现 Store

先看登录流程实际用到哪些数据。只做账号密码登录时，实现 `Users` 即可。下面列出可选的存储接口，实际方法见 [src/store](src/store)。

```rust
pub trait Users {}    // 读取账号和密码凭证
pub trait Clients {}  // 读取 OAuth/OIDC 客户端
pub trait Secrets {}  // 短期验证码、state、nonce、单次凭证
pub trait Factors {}  // TOTP 绑定
pub trait Passkeys {} // Passkey 保存和计数器条件更新
pub trait Devices {}  // Device 保存、更新和撤销
pub trait Events {}   // 审计事件写入
pub trait Limits {}   // 发送、校验频控和失败锁定
```

`State::new` 和 `Nonce::new` 只生成随机值；跨请求保存和单次消费由调用方负责。把值原样写入 `Secrets` 后，回调时使用 `State::take` 或 `Nonce::take`，它们通过 `Secrets::take_if` 原子消费，重复回调会失败。

例如，账号密码节点会调用 `Users`，短信验证码节点会调用 `Secrets`，TOTP 节点会调用 `Factors`，审计节点会调用 `Events`。这些接口只定义 bridge 需要什么数据，不规定调用方如何建表或如何使用 Redis。

这些 trait 不是数据库实现。调用方需要自行处理：

- Key 的租户、应用和平台命名空间。
- TTL、原子消费和并发更新。
- 用户是否存在、是否启用、是否被锁定。
- Passkey 计数器条件更新和 Device 一次性编号的单次消费。

### 1.1 注入频控和锁定

假设用户可以用密码或短信登录。密码输错多次后，应用规定暂停密码登录 15 分钟，用户仍可通过短信登录。要实现这个规则，可以把密码和短信放在通向 `Join::Any` 的两条分支上，只给密码节点设置失败锁定策略。

```rust
use halo::bridge::{Node, Services};

// 这个例子既有密码校验，也有短信签发。发送节点另需 .sms(sender)。
let services = Services::new()
    .users(users)         // 按账号查询用户和密码哈希。
    .secrets(secrets)     // 保存签发的验证码。
    .limits(app_limits);  // 执行窗口计数和锁定规则。

// 密码节点把这三个参数交给应用的 Limits 实现。时间单位都是秒。
let password = Node::verify("password", "password")
    .args(serde_json::json!({ "limit": 5, "window": 60, "lock": 900 }))
    // 本次登录最多重试一次。跨登录的次数由应用的存储累计。
    .retries(1);

// 另外限制短信签发频率。签发成功不会清除密码错误次数。
let sms = Node::issue("issue", "sms")
    .args(serde_json::json!({ "limit": 1, "window": 60 }));
```

未配置规则的节点不会访问 `Limits`。内置签发、发送和校验节点支持规则。检查和审计节点不接受这组参数。只对需要限制的节点同时配置 `args.limit` 和 `args.window`。`Rule::lock` 默认是 0。应用决定统计窗口、锁定条件和解锁时间，Bridge 按操作、认证方式、节点与实际验证或发送目标生成计数键。两个入口即使都叫 `login`，密码和 TOTP 也会分别计数。`password` 与 `account.password` 使用同一套密码计数。应用负责为不同业务范围隔离这些键。

| 调用方实现的方法 | 调用时机 | 应用应做什么 |
| --- | --- | --- |
| `allow(key, rule)` | 签发、发送或校验之前 | 检查该方式是否已锁定、执行频率是否超限。允许执行返回 `Decision::Allow` |
| `count(key, rule)` | 凭证校验失败后 | 原子增加连续失败次数。刚达到锁定条件时立即返回 `Decision::Locked`，否则可返回 `Allow` 保留原始失败原因 |
| `reset(key)` | 该方式校验成功后 | 清除该键的连续失败次数，保留其他方式的计数和发送频率窗口 |

只实现 `allow` 时，`count` 和 `reset` 默认不做任何存储操作。存储或网络故障不会触发失败计数。

**如何处理返回值**

- `Decision::Limited { retry_after: Some(30) }` 暂停当前节点，返回 `Progress::Retry`。应用等 30 秒后再继续，Bridge 不自动等待。即使节点没有配置 `retries` 也可继续。等待不扣除节点重试次数和访问次数，仍受流程总步数与有效期限制。
- `Decision::Locked { retry_after: Some(900) }` 结束当前认证分支。`Any` 有备用方式时，按下一次 `Need` 请求输入。若密码是必经步骤，或 `All` 要求它通过，本次流程返回 `Deny`。即便密码节点允许重试，也不能在这个分支继续尝试。
- `retry_after: None` 表示应用未给出等待时长。页面可以提示稍后再试，无需猜测倒计时。`Deny` 表示本次流程已结束，解锁后要新建流程。

```rust
use halo::bridge::{Progress, Reason};

// 先看流程能否继续，再按原因决定页面提示。无需解析英文错误信息。
match &progress {
    Progress::Retry { reason: Reason::Limited { retry_after }, .. } => {
        // Some 表示还要等待多少秒。None 表示剩余时间未知。
        if let Some(seconds) = retry_after {
            println!("请在 {seconds} 秒后重试");
        } else {
            println!("请求频繁，请稍后重试");
        }
    }
    Progress::Retry { reason: Reason::InvalidCredentials, .. } => {
        // 再次调用 run 获取 Need.fields，按要求重新提交密码。
        println!("账号或密码错误");
    }
    Progress::Deny { node, reason: Reason::Locked { .. } } => {
        // 当前登录已经结束。由应用根据节点判断锁定范围，不能据此给整个账号加锁。
        println!("节点 {node} 暂时无法使用");
    }
    // 其他情况沿用正常的 Need、Retry、Deny 和 Done 处理。
    _ => {}
}
```

短信和邮件登录时，Bridge 先核对验证码，再查询账号，最后用 `take_if` 原子消费。账号存储临时不可用时，验证码仍按原来的时间过期。配置了重试次数的流程可以提示用户重填原验证码。已经过期、替换或用掉的验证码需要重新获取。是否发送新码由应用决定。

短信、邮箱验证码和 TOTP 错误使用 `Reason::InvalidCode`。只有底层明确报告过期时才返回 `Reason::ExpiredCode`。自定义 Runner 可用 `Reason::Custom` 携带稳定标识，避免放入密码、验证码或底层错误详情。直接调用 `Code::issue_with_rate` 时，限流和锁定分别以 `Error::Limited` 和 `Error::Locked` 返回。

**如何由应用锁定整个账号**

在分支前放置 `Node::check("account", "custom.account")`，让应用的 Runner 根据已收集的账号信息查询业务状态。Bridge 不推断多个登录方式是否属于同一业务账号。下面是该 Runner 的拒绝分支，账号未锁定时按正常路由返回 `Output::Pass`。

```rust
// account_locked 和 remaining 来自应用自己的账号策略。
if account_locked {
    return Ok(Output::Deny {
        reason: Reason::Locked { retry_after: remaining }, // 可选的剩余秒数
        route: None, // 无需额外的审计节点，立即终止整次登录
        data: serde_json::Value::Null, // 不返回账号或凭证详情
        at: halo::pkg::time::now(), // 由服务端记录判定时间
    });
}
```

只有检查节点可以返回 `Output::Deny`。应用明确拒绝后，备用分支不会执行。普通认证方式锁定使用 `Output::Fail`。完整的调用方示例见[锁定与限流回归测试](tests/pipeline_services/limits.rs)。

**如何在等待后继续**

校验节点会清除旧密码和验证码。再次调用 `run` 获取缺少的字段。签发或发送节点可在等待后直接重新执行。建议优先在签发前限流。如果已签发验证码，发送节点需要跨请求等待，请先把 `code_key` 与本次流程和节点绑定，单独保存在应用的服务端短期存储中。

```rust
// 仅用于内置 issue → send 流程，节点 ID 分别是 issue 和 send。
let reference = run.context.data["issue"]["code_key"].clone();
// 应用另存 reference 后，清理短期数据再持久化 Run。
run.clear();
let bytes = serde_json::to_vec(&run)?;

// 等待结束后，从服务端取回 Run 和原来的 reference，不能接受浏览器提供的键。
let mut run = pipeline.restore(&bytes, halo::pkg::time::now())?;
let send = run.payloads.get_mut("send")
    .ok_or_else(|| halo::Error::Internal("缺少待发送节点".into()))?;
send["code_key"] = reference;
// 继续发送已经签发的验证码。若已过期，应用可引导用户重新申请。
let progress = pipeline.run(&mut run, &services).await?;
```

验证码失败次数必须通过 `Secrets::incr` 原子递增。刷新令牌轮换必须通过 `Secrets::claim` 原子占用旧令牌摘要；同一个旧令牌只有第一个并发请求可以成功。存储不支持这些原子操作时，相关校验会返回错误，调用方应接入 Redis、数据库原子命令或自己的等价实现。

审计事件使用 `Identity` 记录主体，不要求 `user_id` 或整数主键。账号密码等基础能力可以继续通过调用方的 `Users` 读取本地账号资料，返回的 `User.subject` 使用字符串主体值，成功后统一输出 `Identity`；业务账号绑定、用户表和主体映射仍由调用方处理。

### 第二步：创建 Cards

管理端发布 Pipeline 前，用 `Cards` 建立“页面可以选择哪些能力”的白名单。它只负责配置校验和页面 Schema，不会启用登录方式，也不会执行登录。

```rust
use halo::bridge::{Cards, Op};

// 创建一个空的能力表。实际项目通常在应用启动时创建一次并复用。
let cards = Cards::new()
    // Input 能力固定登录页需要的字段。页面只能按这里声明的字段提交。
    .field(Op::Input, "account", "account", "string", false)
    .field(Op::Input, "account", "password", "string", true)
    // Verify 表示“校验已经提交的材料”。
    // 这里允许页面配置账号密码校验。
    .field(Op::Verify, "password", "account", "string", false)
    .field(Op::Verify, "password", "password", "string", true)
    // 允许页面配置 TOTP 校验节点。
    .add(Op::Verify, "totp")
    // 允许页面配置短信验证码校验节点。
    .add(Op::Verify, "sms")
    // Issue 表示“生成或签发材料”。
    // 这里允许页面配置短信验证码签发节点。
    .add(Op::Issue, "sms")
    // Effect 表示“产生外部副作用”。
    // 这里允许页面配置短信发送节点。
    .add(Op::Effect, "sms.send")
    // 允许页面配置审计副作用节点。
    .add(Op::Effect, "audit")
    // 给 password 能力声明一个可选的字符串参数 source。
    // required=false：页面可以不填；secret=false：它不是密钥引用。
    .arg(Op::Verify, "password", "source", "string", false, false)
    // 给短信签发能力声明一个可选的场景参数 scene。
    .arg(Op::Issue, "sms", "scene", "string", false, false);

// 能力也可以声明固定的输出字段。
// Runner 返回的数据必须符合这个结构，不能临时增加未知字段。
let cards = cards
    .output(Op::Verify, "password", "subject", "string", false)
    .output(Op::Verify, "password", "authenticated", "boolean", false);

// 导出页面编辑器使用的 JSON Schema。
// 页面可以根据它显示能力、参数类型和必填关系。
let schema = cards.schema();
```

`field` 和 `optional` 定义能力支持的固定输入。以一个密码节点为例，字段信息依次经过以下步骤。

1. 在应用启动时注册 `Card.fields`，写明账号和密码各自的类型、是否必填、是否保密。
2. 编辑器读取 `Cards::schema()` 中的 `operations.verify[].input` 生成表单。这个 `input` 来自 `Card.fields`，读取为 `Card` 时仍使用 `fields`。
3. 保存流程时，节点只引用能力码和参数，并保留节点 ID、边等编排信息。节点 JSON 含有 `fields` 或 `input` 会被拒绝。
4. 编译时把能力字段写入 `Node.input`。需要补充输入时，`Progress::Need.fields` 会列出字段名。页面根据能力定义判断哪些字段必填，用户提交的数据必须符合该节点的声明。

这段代码只注册“允许配置的能力”，不会生成下面这些登录流程：

```text
账号密码 → TOTP
手机号 → 滑块 → 短信签发 → 短信发送 → 短信校验
```

真正的登录顺序仍然保存在 `PipelineConfig.nodes` 中。例如，只有 PipelineConfig 中同时出现 `issue(sms)`、`effect(sms.send)` 和 `verify(sms)`，并且边把它们连接起来，登录时才会执行完整的短信流程。

每个参数的含义是：

```text
.add(op, code)
  op   ：节点类别，Input / Check / Issue / Verify / Effect
  code ：能力码，例如 password、totp、sms.send

.field(op, code, name, kind, secret)
  name   ：能力固定的输入字段名
  kind   ：字段类型，例如 string、integer、boolean、object
  secret ：是否属于敏感输入字段

.optional(op, code, name, kind, secret)
  注册一个可以省略的输入字段。字段仍然属于能力固定契约，页面不能改名或换类型。

.arg(op, code, name, kind, required, secret)
  name     ：页面参数名
  kind     ：参数类型，例如 string、integer、boolean、object
  required ：是否必须填写
  secret   ：是否只能保存为 {"$secret":"..."} 引用

.output(op, code, name, kind, secret)
  name   ：Runner 固定返回的字段名
  kind   ：返回字段类型
  secret ：是否属于敏感输出字段
```

下面是短信签发节点的配置片段。`scene` 是注册表允许的字符串参数。

```json
{
  "id": "issue_sms",
  "type": "issue",
  "code": "sms",
  "args": {
    "scene": "login"
  }
}
```

如果页面提交了未注册的 `wechat` 能力、把 `scene` 写成数字，或者使用了没有声明的参数，`config.compile_with(&cards)` 会拒绝发布。

自定义能力使用 `custom.*` 命名空间：

```rust
// 只允许页面使用这个自定义能力码；具体执行仍由自定义 Runner 提供。
let cards = cards.add(Op::Verify, "custom.card");
```

页面只能引用已经注册的能力码。未知能力、错误参数类型、缺少必填参数和非法边都会在发布阶段被拒绝。

### 第三步：保存并编译 PipelineConfig

调用方可以把下面的 JSON 保存到数据库的登录方式配置中。这个 JSON 是“登录流程”，不是 `Cards` 能力表：

```json
{
  "version": 1,
  "start": "input",
  "max_steps": 128,
  "nodes": [
    {
      "id": "input",
      "type": "input",
      "code": "account",
      "edges": [{"to": "password"}]
    },
    {
      "id": "password",
      "type": "verify",
      "code": "password",
      "args": {"source": "company"},
      "edges": [{"to": "done"}],
      "retries": 1
    },
    {
      "id": "done",
      "type": "effect",
      "code": "audit",
      "once": true
    }
  ]
}
```

字段含义：

- `version`：配置格式版本。
- `start`：第一次进入的节点 ID。
- `max_steps`：单次认证最多推进多少步。
- `nodes`：登录节点列表。
- `type`：节点职责，例如 `input`、`verify`、`issue`、`effect`。
- `code`：该职责使用的能力码，例如 `password`、`sms.send`。
- `args`：传给能力实现的页面参数。
- `input`：由能力注册表提供的固定输入字段，不能写入 Pipeline JSON。
- `output`：由能力注册表提供的固定输出字段，不能写入 Pipeline JSON。
- `edges`：当前节点完成后去哪里。

编译时校验配置：

```rust
use halo::bridge::{Pipeline, PipelineConfig};

let config: PipelineConfig = serde_json::from_str(json_text)?;
let pipeline: Pipeline = config.compile_with(&cards)?;
// 下一步组装执行器后，再用 cards.run 检查节点依赖和版本。
```

`serde_json::from_str` 只负责把 JSON 读成 Rust 配置；`compile_with` 才会检查能力码、参数、节点 ID、边和回边；`cards.run` 再检查实际 Runner 是否支持这些能力。三个步骤都成功后，配置才适合发布。

输入节点只能结束或走一条默认边。要按结果分流，先把输入交给检查节点。使用内置 `Services` 时，`cards.run` 还会核对已声明的字段和输出。例如账号密码校验要求 `account` 和 `password`，不能把 `account` 写成 `username`。显式声明输出时要同时包含 `authenticated` 和 `subject`。自定义 Runner 通过自己的 `supports` 决定支持哪些声明。

前面配置里的 `source` 只是一个声明过的可选参数。内置密码节点始终查询注入的 `Users`。需要按 `source` 选择外部认证系统时，由自定义 Runner 读取这个参数。

直接调用 `cards.validate(&config)` 和执行 `config.compile_with(&cards)` 使用同一套校验。需要运行流程时，直接编译一次即可。图、步数上限或引用的能力定义发生改变后，旧 `Run` 无法在新流程里继续。只修改未使用的能力不会影响恢复。

### 第四步：创建默认 Services 或自定义 Runner

应用启动时，按要支持的登录方式创建执行器。使用同一组依赖的多条流程可以复用它。每次登录分别创建 `Run`。登录流程、密钥和存储连接都由应用提供。

**只使用密码登录**

```rust
use halo::bridge::{Cards, Op, Services};

// users 是应用实现的 Users。默认密码算法已经可用。
let services = Services::new().users(users);

// 声明账号和密码字段。保密标记只加在密码上。
let cards = Cards::new()
    .field(Op::Verify, "password", "account", "string", false)
    .field(Op::Verify, "password", "password", "string", true);

// 只执行密码校验。登录页提交这两个字段后即可继续。
let config: halo::bridge::PipelineConfig = serde_json::from_value(serde_json::json!({
    "start": "login",
    "nodes": [{"id": "login", "type": "verify", "code": "password"}]
}))?;
let pipeline = config.compile_with(&cards)?;

// 发布前确认执行器能处理实际用到的节点。这一步不会查用户或发送消息。
cards.run(&pipeline, &services)?;
```

[完整密码登录示例](examples/services.rs)包括 `Users` 实现、密码哈希、输入提交和结果检查。可在仓库根目录执行 `cargo run --no-default-features --example services`。

**给流程增加审计或 TOTP**

第三步的 JSON 还包含审计节点，所以需要接入 `Events`。如果还要用 TOTP，就再提供 `Factors`。注入依赖只让相应节点可以执行，验证顺序和是否执行仍由流程配置决定。

```rust
// 接着第三步的配置，创建能验证密码并写入审计事件的执行器。
let runner = Services::new()
    .users(users)    // 用户查询供密码节点使用。
    .events(events); // 应用负责保存审计事件。

// 如果其他流程也使用 TOTP，可以继续添加绑定查询。
let runner = runner.factors(factors);

// 这里只检查本次发布的流程。审计流程不会因为注入了 Factors 就额外要求动态码。
cards.run(&pipeline, &runner)?;
```

如果组装逻辑写在单独的函数里，可以返回 `impl Runner`，由编译器推断各个存储的具体类型。

```rust
use halo::bridge::{Events, Runner, Services, Users};

// 接收应用自己的实现，无需向调用方暴露所有可选存储的类型。
fn login(users: impl Users, events: impl Events) -> impl Runner {
    Services::new().users(users).events(events)
}
```

#### 按节点选择依赖

| 实际执行的节点 | 应用要提供什么 | 需要额外开启的 feature |
| --- | --- | --- |
| `verify(password)` 及账号、邮箱、手机密码 | `.users(users)`，可选 `.codecs(codecs)` | 无 |
| `verify(totp)` 直接用账号登录 | `.users(users).factors(factors)` | 无 |
| `verify(totp)` 已有身份 | `.factors(factors)`，可选 `.totp(verifier)` | 无 |
| `issue(sms)`、`issue(email)`、人机验证码签发与校验 | `.secrets(secrets)` | 无 |
| `effect(sms.send)` | `.secrets(secrets).sms(sender)` | `sms` |
| `effect(email.send)` | `.secrets(secrets).mail(sender)` | `mail` |
| `verify(sms)`、`verify(email)` 登录 | `.secrets(secrets).users(users)` | 无 |
| `check(risk)`、`check(risk.score)` | `.risk(engine)` | 无 |
| `effect(audit)` 及其他内置审计事件 | `.events(events)` | 无 |
| `issue(device)`、`verify(device)` | `.devices(devices).secrets(secrets)` | `enterprise` |
| `issue(passkey)` 生成注册选项 | `.passkey_issue(issuer)`，输入包含 `subject`、`name`、`display_name` | `passkey` |
| `issue(passkey)` 发起认证 | `.passkey_issue(issuer).passkeys(passkeys)`，已有身份 | `passkey` |
| `verify(passkey)` 完成认证 | `.passkey_verify(verifier).passkeys(passkeys).secrets(secrets)` | `passkey` |

TOTP 有两种常用接法。先看用户进入流程时是否已经通过了身份验证。

- 直接用账号和动态码登录时，在 TOTP 的 `Card` 上把 `account` 和 `code` 都声明为必填，注入 `Users` 和 `Factors`。使用 `cards.run(&pipeline, &services)?` 预检。仅声明 `code` 的入口无法识别账号，预检会报错。入口前的普通输入表单不会确认身份。
- 已经验证过身份时，只声明 `code`，只需注入 `Factors`。如果密码校验就在这条流程里，仍用普通预检。若应用在流程开始前就确认了身份，请像下面这样把初始上下文传给预检。

```rust
// 应用从前一步成功的服务端认证中取得身份。不要直接使用浏览器提交的身份。
let context = Context {
    identity: Some(verified_identity),
    ..Context::default()
};

// 这条流程从二次验证开始，只读取该身份绑定的 TOTP 参数。
let services = Services::new().factors(factors);

// 预检只检查入口条件和依赖，不读取密钥，也不执行验证。
cards.run_with(&pipeline, &services, &context)?;

// 启动时仍需传入本次登录的可信身份。预检不会把身份写进共享配置。
let (mut run, progress) = pipeline.start(context)?;
```

预检可以判断入口条件，无法预测后续自定义 Runner 会返回什么身份。后续 TOTP 节点执行时仍会按实际身份检查依赖。

#### 怎么定位配置缺项

例如一个流程只签发和发送短信，应用已开启 `sms`，却只创建了空的 `Services`。下列例子可以直接放进测试。

```rust
use halo::bridge::{Cards, Error, Node, Op, Pipeline, Services};

// 发布前模拟一个缺少存储和短信通道的环境。
let services = Services::new();
let cards = Cards::new()
    .add(Op::Issue, "sms")         // 生成验证码并保存。
    .add(Op::Effect, "sms.send");  // 按上一节点给出的键读取并发送。

// 这两个节点都需要 Secrets，发送节点还需要 SmsSender。
let pipeline = Pipeline::new("create", vec![
    Node::issue("create", "sms").edge(None::<String>, "deliver"),
    Node::effect("deliver", "sms.send"),
]);

// 一次拿到两行缺项。只向配置人员展示，不展示给正在登录的用户。
let Err(Error::Missing(detail)) = cards.run(&pipeline, &services) else {
    panic!("预期预检报告缺少的依赖");
};
assert!(detail.contains("create") && detail.contains("deliver"));
assert!(detail.contains("Secrets") && detail.contains("SmsSender"));
```

预检只检查流程引用的能力。功能未编译时，错误会带上需要启用的 feature。补齐依赖后重新执行 `cards.run`。运行时也会在执行对应节点前检查，建议始终先预检整张图，避免先前的节点已经产生实际操作。未提供通道会报错，显式提供但关闭的非严格通道会跳过投递并返回 `sent=false`、`simulated=false`。严格模式在预检时就拒绝关闭的通道。

`Services` 会把密码、验证码、设备签名和 Passkey 的认证拒绝转换成 `Output::Fail`。Pipeline 根据重试次数和汇聚规则返回 `Retry`、`Deny`，或继续执行备用分支。直接调用基础因子时仍返回原有的 `Result`。设备签名按服务器时钟检查，允许的时间差为 120 秒。

存储故障和暂时性网络故障在 `Services` 层保留为错误。节点还有重试次数时，Pipeline 返回带 `Reason::Unavailable` 的 `Retry`。未配置重试或重试次数耗尽时，调用方收到原始 `Err`，备用认证不会因此启动。配置错误和未注册能力直接返回错误。调用方可以据此区分认证拒绝和接入问题。

如果某一步必须使用公司自己的账号系统、风控系统或验证码服务，就实现 `Runner`：

```rust
// 第 6 节给出 CompanyPassword 的实现。它只处理自己声明支持的密码节点。
let runner = Fallback::new(CompanyPassword, services);

// 发布配置前，确认组合后的 Runner 支持每个实际使用的能力和版本。
cards.run(&pipeline, &runner)?;
```

`Fallback` 根据 `supports` 选择执行器。首选执行器声明支持但返回 `Error::Unsupported` 时，备用执行器必须支持该节点且能力版本一致才会接手。认证拒绝、存储故障和网络错误都不会触发切换。

### 第五步：启动认证运行

登录请求开始时，调用方加载对应登录方式的 PipelineConfig，创建 `Context`，然后启动：

```rust
let context = Context {
    protocol: Some("password".into()), // 当前认证方式
    connection: Some("browser".into()), // 当前客户端平台
    ..Context::default()
};

// start 创建短期 Run，并返回第一个需要处理的节点。
let (mut run, progress) = pipeline.start(context)?;
```

`Context` 是本次认证的请求上下文。`protocol` 和 `connection` 是调用方传入的业务信息；`start` 会创建短期 `Run`，并返回当前需要处理的第一个节点。

Runner 收到的 `Context` 只包含当前节点沿流程继承的数据，不会把其他并行分支的输入一起传入。`request` 和 `meta` 也会先清理已知敏感字段。完整的流程记录仍保存在 `Run` 中，调用方不要把 `Context` 当作业务用户对象或 Session。

`Progress::Need` 表示当前节点需要调用方提供输入或执行器继续执行：

```rust
match progress {
    Progress::Need { node, kind, fields } => {
        // 根据 fields 收集用户输入，或调用 Runner 执行该节点。
        println!("node={node}, kind={kind}, fields={fields:?}");
    }
    Progress::Done => println!("already done"), // 流程已经完成
    Progress::Retry { node, reason } => println!("retry {node}: {reason}"), // 可重试
    Progress::Deny { node, reason } => println!("deny {node}: {reason}"), // 拒绝并结束
}
```

`Need` 表示还没有完成当前节点；`Retry` 表示可以按策略重新执行；`Deny` 表示流程被拒绝；只有 `Done` 才能进入调用方的登录成功处理。

### 第六步：提交用户输入

`Event::Input` 只提交当前节点的数据。提交后，调用方再次执行 Pipeline：

```rust
let progress = pipeline.resume(
    &mut run,
    Event::Input {
        node: "input".into(), // 必须是当前等待输入的节点
        data: serde_json::json!({
            "account": "alice",
            "password": "secret"
        }),
        at: halo::pkg::time::now(), // 调用方记录输入时间
    },
)?;

// 让 Runner 自动推进后续校验、签发、发送和审计节点。
let progress = pipeline.run(&mut run, &runner).await?;
```

第一段 `resume` 把账号密码交给当前 `input` 节点；第二段 `run` 让 Runner 自动推进后续节点。调用方不能跳过 `resume` 直接伪造 `Done`，也不能把一个节点的数据提交给另一个节点。

调用方只提交 `Event::Input`。`Event::Pass` 和 `Event::Fail` 是 Runner 返回给 Pipeline 的内部结果，不能用来手工把密码、TOTP、Passkey 或其他校验节点标记为通过。需要输入的 `Verify` 节点也使用 `Event::Input` 提交原始数据，提交后再调用 `run` 由 Runner 完成检查。

声明输入后，`Check`、`Issue`、`Effect` 会从上游数据中提取自己需要的字段，再检查类型和必填项。缺少数据时不会调用该节点的 Runner，也不会申请外部执行租约。未声明输入字段的自定义节点仍接收当前路径的输入。

例如，登录表单接收账号和密码，接下来两次检查都只声明 `account`，最后的密码校验声明 `account` 和 `password`。只要中间检查沿单条路径返回 `data: Value::Null`，两次检查就都只看到账号，校验节点仍能收到密码。验证完成后，后面的审计节点不会继承密码。遇到分叉、汇聚或有输出的检查时，不会按这条规则自动转交密码。请根据 `Need.fields` 收集仍缺少的输入。

签发节点的结果会放在 `run.context.data` 中。只把 Passkey 的 `options` 或验证码图片等展示数据交给浏览器。Passkey 的 `state` 留在服务端，由应用设置过期时间并在校验时取回。含有这些敏感值的 `Run` 不能直接序列化。

`Done` 表示配置的步骤已执行完。只有发短信的流程也能返回 `Done`。签发应用 Token 前，调用方还要确认流程包含所需验证，并检查 `run.context.identity`。收到 `Retry`、`Deny` 或 `Need` 时都不能签发登录结果。

### 第七步：保存和恢复 Run

如果登录需要跨 HTTP 请求继续，调用方保存序列化后的 Run，并设置自己的短期 TTL：

```rust
// 如果下一步还需要 state 等临时数据，请先把它们另存到服务端短期存储。
run.clear();
// 设置这次登录的截止时间，示例给用户留出五分钟。
let run = run.expires_at(halo::pkg::time::now() + 300);
// 仅在序列化成功后才写入存储，避免覆盖上一份可用的记录。
let encoded = serde_json::to_vec(&run)?;
// 写入调用方自己的 Redis 或数据库，并设置短 TTL。
```

`run.payloads` 只供活动节点传递输入。已完成节点的公开结果从 `run.context.data` 读取。序列化和恢复都会检查集合数量、单个值与上下文的大小。紧凑 JSON 最多 512 KiB，存储时请用 `serde_json::to_vec`。如果仍有敏感数据或超出上限，序列化会报错。只保存下一步需要的数据，大对象请由调用方另存。

恢复时必须加载同一版本的 Pipeline：

```rust
// 只从调用方自己的可信短期存储读取，不接受浏览器直接提交的 Run JSON。
let mut run = pipeline.restore(&encoded, halo::pkg::time::now())?;
// 使用发布时的同一份 Pipeline 继续执行。
let progress = pipeline.run(&mut run, &runner).await?;
```

`Pipeline::restore` 会检查配置版本、hash、当前节点、就绪节点、步数和 `expires_at`。如果配置版本或 hash 不一致、状态过期或包含未知节点，bridge 会拒绝继续，避免新配置误接管旧认证流程。

`Context`、节点输入、Evidence 和 Run 中的 JSON 值有统一大小、深度、字段数和数组长度上限；超出限制的请求会在启动、提交输入或序列化时被拒绝。Provider 的原始响应也应由调用方在 HTTP 层限制响应体大小后再交给 Runner。

Run 会拒绝持久化密码、验证码、Token、state、nonce 等敏感字段。调用方仍应在存储层设置认证流程 TTL，并在登录结束、失败或取消时删除 Run。

`AuditEvent::with_metadata` 会在写入前递归删除密码、验证码、Token、Secret、state、nonce、credential 等敏感字段；业务 metadata 仍应控制大小，避免把完整 Provider 原始响应写入审计记录。

如果流程需要跨请求暂停，调用方先把当前节点展示给用户所需的 `challenge`、Passkey `options` 或 `state` 保存到自己的短期存储，然后调用 `run.clear()` 清理 Run 中的临时材料，再保存 Run。下一次提交输入时，把短期存储中的 `state` 或验证码材料放回 `Event::Input`，bridge 不替调用方保存这些内容。

## 5. 常见流程示例

通过因子的 `result` 方法可以得到 `AuthResult`。`identity` 说明验证通过的是谁，`method` 说明使用了哪种方式，`at` 是验证成功的 Unix 秒时间戳。用户名、手机号和邮箱加密码都属于 `Password`。短信、邮件和身份验证器生成的动态码分别属于 `Sms`、`Email` 和 `Totp`。验证顺序由 Pipeline 的节点与路由决定，应用根据实际通过的步骤判断是否满足登录要求。

### 5.1 账号密码

流程：

```text
1. 输入账号和密码
   input(account, password)
2. 校验账号密码
   verify(password)
3. 写入认证审计事件
   effect(audit)
4. Pipeline 返回 Done
```

这里的 `password` 是能力码，不是字段名。`verify(password)` 会读取上游 `input` 节点传下来的 `account` 和 `password`：

```text
input 节点
  输入：account、password
  作用：收集用户输入，不查询用户，也不判断密码

verify(password) 节点
  输入：account、password
  执行：调用方提供的 Users Store 查询账号，使用密码算法校验哈希
  结果：成功时输出 Identity，失败时返回 InvalidCredentials

effect(audit) 节点
  输入：认证结果和请求上下文
  执行：调用 Events Store 写入审计事件

Done
  含义：bridge 认证流程完成；调用方此时才签发自己的应用 Token 或创建 Session
```

节点构造：

```rust
let pipeline = Pipeline::new(
    // 从 input 节点开始执行。
    "input",
    vec![
        // 收集账号和密码；input 不查询用户，也不校验密码。
        Node::input("input", vec!["account".into(), "password".into()])
            // 没有命名 route，表示沿默认边进入 password。
            .edge(None::<String>, "password"),
        // 使用 password 能力校验上游传来的 account 和 password。
        Node::verify("password", "password").edge(None::<String>, "audit"),
        // 使用 audit effect 写入审计，并且同一个 Run 只执行一次。
        Node::effect("audit", "audit").once(true),
    ],
);
```

这三个节点分别表示：第一个节点收集账号和密码；第二个节点使用 `password` 能力校验；第三个节点写入审计。`.edge(None, "password")` 表示成功后沿默认边进入 `password` 节点。

默认 `Services` 通过调用方实现的 `Users` 查询账号，使用内置算法校验密码。账号、密码哈希和算法标识由调用方保存。

要支持已有密码算法，实现 `Codec` 并通过 `.codecs(...)` 注入。用户名、邮箱和手机号密码节点共用这组算法。

```rust
use halo::bridge::{Codecs, Services};

// company_codec 是应用提供的 Codec。给它分配单独的 Algorithm::Custom 编号。
// 保留内置算法，便于同时校验使用不同算法保存的密码。
let codecs = Codecs::new().with(company_codec);

// 内置节点根据每个用户的 password_algorithm 选择算法。
// 上面的流程还要记录审计，因此同时提供 Events。
let services = Services::new()
    .users(users)
    .codecs(codecs)
    .events(events);
```

缺少哈希对应的算法时，执行器返回接入错误。若要把整个认证步骤交给已有的账号系统，可以使用第 6 节的自定义 Runner。

### 5.2 手机号、滑块、短信验证码

```rust
// 该流程只发送短信，开启 sms 即可。sms 是应用配置好的 SmsSender。
let services = Services::new()
    .secrets(secrets) // 保存滑块答案和短信验证码，提供原子消费和失败计数。
    .sms(sms)         // 在 sms.send 节点发送验证码。
    .users(users);    // 验证通过后，按手机号查询身份。
```

如果改成邮箱登录，开启 `mail`，改用 `.mail(mailer)` 并将手机号字段和短信节点换成邮箱字段与邮件节点。两种登录方式也能共用同一个执行器。

流程：

```text
1. 输入手机号：`input(phone)`
2. 签发滑块，等待用户操作后校验：`issue(captcha.slider) → input(answer) → verify(captcha.slider)`
3. 生成短信验证码：`issue(sms)`
4. 发送短信：`effect(sms.send)`
5. 输入短信验证码：`input(code)`
6. 校验短信验证码：`verify(sms)`
7. 返回 `Done`
```

每一步的实际含义：

```text
input(phone)          只收集手机号
issue(captcha.slider) 生成滑块并返回展示数据
input(answer)         收集滑块编号、类型和位置
verify(captcha.slider) 校验用户提交的滑块结果
issue(sms)            生成验证码并写入 Secrets
effect(sms.send)      从 Secrets 读取验证码并调用短信 Sender
input(code)           收集用户输入的短信验证码
verify(sms)           消费并校验验证码，成功后输出 Identity
Done                  调用方可以签发自己的应用登录结果
```

节点构造：

```rust
let pipeline = Pipeline::new(
    // 手机号是整个流程的起点。
    "phone",
    vec![
        // 收集用户输入的手机号。
        Node::input("phone", vec!["phone".into()])
            // 默认进入 captcha 节点。
            .edge(None::<String>, "captcha"),
        // 生成滑块。把 challenge 中的图片、编号等展示数据返回给页面。
        Node::issue("captcha", "captcha.slider")
            .edge(None::<String>, "answer"),
        // 停在此处。收到用户提交的滑块位置后，再继续执行。
        Node::input("answer", vec!["id".into(), "captcha_type".into(), "offset_x".into()])
            .edge(None::<String>, "slider"),
        // 按签发时的验证码类型校验，成功后才允许签发短信验证码。
        Node::verify("slider", "captcha.slider")
            .edge(None::<String>, "issue"),
        // 生成短信验证码并把短期材料写入 Secrets。
        Node::issue("issue", "sms")
            .edge(None::<String>, "send"),
        // 从 Secrets 读取验证码并调用短信 Sender。
        Node::effect("send", "sms.send")
            .edge(None::<String>, "code"),
        // 收集用户输入的短信验证码。
        Node::input("code", vec!["code".into()])
            // 默认进入短信校验节点。
            .edge(None::<String>, "check"),
        // 消费并校验短信验证码，成功后输出 Identity。
        Node::verify("check", "sms"),
    ],
);
```

这段配置把业务步骤和能力职责一一对应：

- `phone` 是用户输入节点。
- `captcha` 签发滑块，`answer` 暂停等待输入，`slider` 校验答案。
- `issue` 生成短信验证码，但不发送短信。
- `send` 执行短信发送副作用。
- `code` 是用户输入节点。
- `check` 消费并校验短信验证码。

这里的职责是分开的：验证码由 issuer 生成，短信由 sender 发送，短信验证码由 verifier 校验。生产环境的验证码 Key、手机号归属和频控由调用方 Store 决定。

如果单独使用验证码因子，签发和校验要选同一个场景。下面两段操作发生在不同请求中，`secrets` 和 `users` 由调用方提供。

```rust
use halo::bridge::Scene;
use halo::validator::issuer::Code;
use halo::factor::basic::code::Sms;

// 第一次请求根据手机号选择登录短信的存储键。
let key = Code::scene_key(Scene::Login, phone);
// 签发 6 位验证码，保存 300 秒。只把验证码交给发送器。
let code = Code::issue(&secrets, &key, 300, 6).await?;
// 发送器由调用方配置。页面只接收发送结果。
sender.send_code(phone, &code, 300).await?;

// 下一次请求使用用户提交的 entered_code。成功后验证码只能消费一次。
let user = Sms::authenticate(&users, &secrets, phone, entered_code).await?;
```

`Scene::Login` 对含 `@` 的邮箱使用 `login_email`，对手机号使用 `login_sms`。邮箱对应 `Email::authenticate`。显式选择其他场景时，签发用 `Code::key(scene, target)`，校验用相同场景的 `authenticate_scene`。升级前使用通用 `login` 键的未过期验证码需要按原场景完成校验，或重新签发。

### 5.3 TOTP 绑定与登录

用户第一次扫码时，身份验证器会保存密钥和生成动态码的参数。以后登录时，应用通过 `Factors::find_totp` 读回同一份绑定。修改新用户的默认参数不会改变已绑定用户的动态码。

| 参数 | 放在哪里 | 含义 |
| --- | --- | --- |
| `algorithm` | `TotpBinding.config` | 默认 `Sha1`，也支持 `Sha256` 和 `Sha512` |
| `digits` | `TotpBinding.config` | 动态码位数，默认 6 位。提交字符串以保留开头的 0 |
| `period` | `TotpBinding.config` | 每隔多少秒更新一次，默认 30 秒 |
| `window` | `verifier::Totp` | 服务端允许偏差的周期数。默认 1，允许前后各一个周期。0 只接受当前周期，超过 10 会报错 |

**第一步，生成绑定二维码**

```rust
use halo::bridge::{pkg::totp::{Algorithm, Config}, validator::issuer};

// 示例使用 8 位动态码，每 60 秒更新一次。常规接入也可以直接选 Config::default()。
let config = Config { algorithm: Algorithm::Sha256, digits: 8, period: 60 };
// 为当前用户生成新密钥。应用在服务端暂存这份密钥和参数，供下一步确认。
let secret = issuer::Totp::secret();
// 第一个参数显示为服务名称，第二个参数帮助用户辨认账号。
let uri = issuer::Totp::uri("Halo", "alice@example.com", &secret, config)?;
// 只在当前用户的绑定页面展示二维码。链接和二维码都包含密钥，请勿记入日志。
let qr = issuer::Totp::qr(&uri)?;
```

选用非默认参数时，先用目标身份验证器扫码验证。部分应用可能忽略自定义参数，详见 [Key URI Format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)。

**第二步，核对首个动态码并保存绑定**

```rust
use halo::bridge::{Error, TotpBinding, pkg::time, validator::verifier};

// entered 是用户提交的动态码。secret 和 config 从服务端暂存的绑定中读取。
let verifier = verifier::Totp::default().window(0);
let now = time::now() as u64;
// 首次校验失败时保留未绑定状态，提醒用户确认扫码账号和设备时钟。
if !verifier.check(&secret, entered, now, config)? {
    return Err(Error::InvalidCredentials);
}
// 首次校验通过后，由应用将绑定与当前身份关联。
let binding = TotpBinding { secret, enabled: true, config };
```

`TotpBinding` 序列化时会跳过 `secret`。应用要单独加密保存密钥，读取时解密，并将它与 `enabled` 和 `config` 一起返回。不要只保存序列化后的 JSON。`Factors` 仍只提供读取接口，启用、解绑和换绑由应用负责。

**第三步，在服务端设置校验策略**

```rust
// 两种登录顺序使用相同的服务端时间容差。已确认身份且只做 TOTP 时可省略 users。
let services = halo::bridge::Services::new()
    .users(users)        // 查询账号，供直接登录或前置密码验证使用。
    .factors(factors)    // 按身份读取已保存的绑定。
    .totp(verifier);     // 使用上一步创建的校验器。
```

`Services` 使用服务器时间。页面只提交账号和动态码等输入，不能通过请求修改时间、算法、位数、周期或容差。节点 `args.window` 用于限流，单位为秒，与动态码的允许偏差独立。

**第四步，选择验证顺序**

```rust
use halo::bridge::{Node, Pipeline};

// 方式一，账号和 TOTP 直接登录。先查询用户，再按身份读取绑定。
let standalone = Pipeline::new("input", vec![
    Node::input("input", vec!["account".into(), "code".into()])
        .edge(None::<String>, "otp"),
    Node::verify("otp", "totp"),
]);

// 方式二，先验证密码。也可以把第一步换成其他能确认身份的认证方式。
let after_password = Pipeline::new("input", vec![
    Node::input("input", vec!["account".into(), "password".into()])
        .edge(None::<String>, "password"),
    // 密码验证成功后，Pipeline 记录已确认的身份。
    Node::verify("password", "password").edge(None::<String>, "code"),
    // 恢复流程后只需要输入动态码，无需重新提交用户名。
    Node::input("code", vec!["code".into()]).edge(None::<String>, "otp"),
    // 按已确认的身份读取原绑定并校验。
    Node::verify("otp", "totp"),
]);
```

直接调用基础因子时，可用 `factor::basic::code::Totp::result` 获得认证结果。需要自定义容差时，未确认身份用 `authenticate_with`，已有身份用 `verify_with`。两者都接收服务端的校验器。可运行的[绑定与校验示例](examples/totp.rs)使用 `Totp::generate_with` 模拟身份验证器，真实登录只接收用户输入的动态码。

### 5.4 密码加 Passkey

```rust
// 开启 passkey 后，按实际站点配置签发器和校验器。
use halo::bridge::{Services, validator::{issuer, verifier}};
let services = Services::new()
    .users(users)          // 密码节点先确认身份。
    .passkeys(passkeys)    // 读取已绑定的凭证，校验通过后有条件地更新计数器。
    .secrets(secrets)      // 校验时原子消费应用先前保存的状态。
    .passkey_issue(issuer::Passkey::new(rp_id, origin, name)?)
    .passkey_verify(verifier::Passkey::new(rp_id, origin, name)?);
```

Passkey 使用两个独立类型。`validator::issuer::Passkey` 负责发起，`validator::verifier::Passkey` 负责完成校验。

Passkey 通常分成签发注册/认证选项和校验浏览器返回值：

```text
1. 已有身份进入 Passkey：`issue(passkey)`
2. 把浏览器返回值提交给：`input(credential)`
3. 校验浏览器凭证：`verify(passkey)`，提交 `input`、`state` 和调用方保存状态的 `state_key`
4. 返回 `Done`
```

注册和认证都要使用应用已确认的身份。注册表单里的 `subject` 必须与该身份一致，来源取自服务端上下文。按身份查询时，存储需同时匹配 `provider` 和 `subject`。例如 GitHub 和微信都返回编号 42，这两个人的凭证仍分别读取。

```rust
// identity 来自服务端上一步已验证的结果。issuer 和 verifier 使用相同的站点配置。
let start = issuer.issue(&identity, "alice", "Alice")?;
// 只将 start.options 返回给浏览器。应用把注册状态保存到本次请求专用的短期键中。
secrets.set(&state_key, &start.state, 300).await?;
// 下一次请求中，应用读取浏览器的注册结果，并从服务端取回对应的状态键。
let state = secrets.get(&state_key).await?.ok_or(halo::Error::InvalidCredentials)?;
// 校验成功后原子消费相同状态，不能再次用这次注册结果写入凭证。
let credential = verifier.register_once(&secrets, &state_key, &response, &state).await?;
// 凭证已带有身份来源和主体，存储实现同时保证凭证编号唯一。
passkeys.save(credential).await?;
// 下次登录时，用完整身份读取该用户的凭证，生成浏览器认证选项。
let keys = passkeys.list(&identity).await?;
let request = issuer.request(&keys)?;
```

`issue(passkey)` 生成浏览器需要的选项和 state。`verify(passkey)` 才会验证签名、浏览器返回的请求数据、凭证 ID 和计数器，并把新的计数器交给 `Passkeys::update` 保存。两个步骤由不同的 Passkey 类型提供。

调用方负责：

1. 先完成用户身份确认。
2. 通过 `issue(passkey)` 获取浏览器选项和 state。
3. 把 state 短期保存到 `Secrets`。bridge 默认限制注册和认证 state 为 256 KiB，超过限制会在签发或校验时拒绝。可以在 issuer 和 verifier 创建后用 `limit(bytes)` 设置更小的上限。
4. 接收浏览器 Passkey 响应后提交给 `verify_once(passkey)`，让 bridge 用 `Secrets::take_if` 原子消费状态。使用默认 `Services` 时，Passkey 校验节点也必须提供 `state_key`。
5. 通过 `Passkeys::update` 做计数器条件更新。

因此，`issue(passkey)` 的结果需要返回给浏览器，浏览器返回的 credential 再由调用方提交给 `input(credential)`；这两个请求之间的 state 由调用方短期保存。调用方可以在自己的存储中设置 TTL、压缩和加密，读取后仍需把原始 state 交给 bridge。直接使用 `verify` 或 `register` 时，调用方必须自己完成同样的单次消费；更安全的入口是 `verify_once` 和 `register_once`。

Pipeline 对 `issue(passkey)`、`verify(passkey)` 和直接连到该校验节点的输入节点，允许顶层 `state` 字符串最多 256 KiB。其他字符串仍限制在 8 KiB，除 `state` 外的单个 JSON 值限制在 64 KiB。把状态单独保存在服务端后，调用 `run.clear()` 再序列化。恢复时由服务端补回 `state` 与 `state_key`，浏览器只提交凭证响应。

bridge 不保存浏览器 Session，也不决定一个用户是否必须启用 Passkey。

### 5.5 风险分支

Runner 返回的每个路由名都要能匹配一条边。未知或重复路由会报错。如果当前节点还有出边，但返回的路由列表为空，必须配置一条默认边。只有没有出边的节点才能直接结束该分支。

密码校验可以返回命名路由：

```text
1. `verify(password)` 校验成功后返回一个 route
2. `normal` 路由：写审计并完成
3. `risk` 路由：先输入并校验 TOTP，再写审计并完成
```

```rust
let pipeline = Pipeline::new(
    // 密码校验是风险路由的起点。
    "password",
    vec![
        // normal 和 risk 是 Runner 返回的命名 route。
        Node::verify("password", "password")
            // 普通风险直接进入审计。
            .edge(Some("normal"), "audit")
            // 高风险先进入 TOTP 节点。
            .edge(Some("risk"), "totp"),
        // 收集高风险分支需要的动态码。
        Node::input("totp", vec!["code".into()])
            // 默认进入 TOTP 校验。
            .edge(None::<String>, "check"),
        // 只有 risk 路由会激活这个节点。
        Node::verify("check", "totp").edge(None::<String>, "audit"),
        // 记录审计；一次 Run 中只记录一次。
        Node::effect("audit", "audit").once(true),
    ],
);
```

这里的两条 `edge` 是命名路由：密码 Runner 返回 `normal` 时直接到审计；返回 `risk` 时进入 TOTP。没有返回的分支不会被激活。

路由由 Runner 返回：

```rust
Ok(Output::Pass {
    routes: vec!["risk".into()], // 选择 password 节点上的 risk 边
    data: serde_json::json!({"risk": "new_device"}), // 传给下游节点
    identity: Some(Identity::new("company", "employee-42")), // 建立或确认身份
    at: now, // 结果时间
})
```

`routes` 决定下一步走哪条边，`data` 是传给下游节点的数据，`identity` 是认证成功后建立或确认的身份，`at` 是结果时间。Pipeline 不解释 `risk` 的业务含义。

Pipeline 不解析脚本表达式；风险判断由调用方 Runner 或风险模块完成。

一个事件返回多个 `routes` 时，Pipeline 会把这些分支加入同一个 `Run` 的就绪队列，并按队列顺序逐个交给 Runner 执行；它不会在内部并发调用 Runner。调用方如果要并发处理互不相关的登录运行，应在自己的 runtime 中并发执行多个 `Run`，单个 `Run` 的状态更新仍需串行保存。

下面的流程在密码已通过、`Context` 已有身份后执行。应用从可信来源提供本次请求信息和历史摘要。

```rust
// 注入评分规则。用户历史摘要由调用方提供。
let services = Services::new()
    .factors(factors) // 已确认身份，TOTP 只需读取绑定。
    .events(events)   // 保存成功或被拒绝的审计事件。
    .risk(RiskEngine::new(RiskConfig::default()));

// 由服务端向 request 提交 context 和 history，避免让浏览器自行决定风险分数。
let pipeline = Pipeline::new("request", vec![
    Node::input("request", vec!["context".into(), "history".into()])
        .edge(None::<String>, "risk"),
    // 正常时记录成功，需要二次验证时等待动态码，阻断时只写拒绝审计。
    Node::check("risk", "risk")
        .edge(Some("allow"), "success")
        .edge(Some("mfa"), "code")
        .edge(Some("block"), "blocked"),
    // 只有中风险路径会停在这里。
    Node::input("code", vec!["code".into()]).edge(None::<String>, "totp"),
    // TOTP 通过后与正常登录共用成功审计。
    Node::verify("totp", "totp").edge(None::<String>, "success"),
    Node::effect("success", "audit").once(true),
    // 只记录拒绝结果。即使写入成功，最终仍返回 Deny。
    Node::effect("blocked", "auth.failed").once(true),
]);
```

内置风险节点判定为 `Block` 时会终止整次流程。未配置 `block` 边时直接拒绝。需要留痕时，把这条边接到一个没有出边的审计节点。写入事件为 `RiskBlocked`，结果为 `Denied`。单独使用 `auth.failed`、`mfa.failed`、`passkey.failed` 记录失败时，审计结果为 `Failure`。

配置固定拒绝出口可以使用 `Node::check("stop", "deny")`。自定义检查也可以返回 `Output::Deny { reason, route, data, at }`。令 `route` 为 `None` 可立即拒绝，指定路由时只允许执行一个终止的 Effect。即使其他分支能够通过 `Any`，也不能改变明确拒绝的决定。

### 5.6 All 和 Any

`Join::All` 要求所有激活分支完成。它表示“每一条被激活的认证路径都必须成功”：

```rust
// join 是汇聚节点：所有已激活分支都成功后才执行 audit。
Node::effect("join", "audit").join(Join::All)
```

`join(Join::All)` 配置在汇聚节点上。两条路径一长一短时，先到的分支会等另一条路径。条件节点没有选中的路径不参与等待。

任一必经分支最终失败时，Pipeline 停止未执行的节点，返回失败节点和原因。以前已经发出的外部请求由调用方处理。

同一路径上，无输出的检查会保留上一步的数据。输入和校验之间插入一次这样的检查，仍可继续验证密码。并行分支在 `All` 处合并普通字段。同名同值保留一份，同名不同值会直接拒绝，避免后到的数据覆盖先到的结果。

`Join::Any` 任一分支成功即可继续。它表示“密码或 Passkey 任意一种通过即可”：

```rust
// join 是汇聚节点：任意一条已激活分支成功后即可执行 audit。
Node::effect("join", "audit").join(Join::Any)
```

`join(Join::Any)` 在第一条分支成功后继续。只通向该汇聚点的备用分支会取消。共享分支仍可处理其他任务，晚到的结果不会覆盖首个成功结果，也不会再次执行汇聚节点。

例如密码或 Passkey 任意一种通过即可。普通失败允许尝试剩余方式，全部失败时拒绝。检查节点明确返回 `Output::Deny` 时立即停止尝试。

### 5.7 有限重试和循环

节点重试次数由 `retries` 控制，循环节点还必须设置 `limit`。例如下面表示最多向 Runner 重试两次，同时整个节点最多进入三次：

```rust
// retries 控制 Runner 失败后的重试次数。
// limit 控制这个节点在整个图中的最大进入次数。
Node::verify("captcha", "captcha.slider")
    .retries(2)
    .limit(3)
```

`retries(2)` 是交给 Runner 的失败重试次数；`limit(3)` 是节点在整个图运行期间允许被激活的次数。两者用途不同，循环节点不能只设置 retries。

收到 `Retry` 时再调用一次 `pipeline.run`，按 `Need.fields` 补交缺少的输入。例如短信校验节点设置 `.retries(1)` 后，首次填错会清除旧验证码，保留手机号。调用方可保存和恢复 Run，向当前校验节点补交 `code`。是否重新发送短信由应用决定。

每次提交输入、通过或失败都会消耗一步。Pipeline 默认最多执行 128 步。步数用尽后，下一个节点不会调用 Runner，也不会申请外部副作用租约。存在回边但没有 `limit` 的图会在发布时被拒绝，避免配置错误造成无限执行。

Pipeline 的基础模型是有向图：没有回边时就是 DAG；需要重试或循环时可以配置带 `limit` 的回边。也就是说，bridge 不把所有流程强行限制成严格 DAG，但任何回边都必须有节点次数上限和全局步数上限。

## 6. 自定义 Runner

bridge 不规定用户名密码、账号查询或密码算法。调用方可以把自己的逻辑写在 Runner 中：

```rust
struct CompanyPassword;

impl Runner for CompanyPassword {
    // 只替换密码校验，保留其他节点原有的执行方式。
    fn supports(&self, node: &Node) -> bool {
        matches!(&node.kind, Kind::Verify(code) if code == "password")
    }

    async fn run(&self, node: &Node, context: &Context) -> halo::Result<Output> {
        // 读取当前节点的输入，缺少数据时拒绝认证。
        let Some(input) = context.data.get(&node.id).and_then(serde_json::Value::as_object) else {
            return Ok(Output::Fail {
                reason: Reason::Custom("invalid_input".into()), // 应用定义的稳定原因
                retry: false,
            });
        };
        let account = input.get("account").and_then(serde_json::Value::as_str).unwrap_or_default();
        let password = input.get("password").and_then(serde_json::Value::as_str).unwrap_or_default();

        // 仅演示返回结果。生产环境应调用应用自己的认证服务。
        if account != "alice" || password != "demo" {
            return Ok(Output::Fail {
                reason: Reason::InvalidCredentials, // 与内置密码节点使用相同的原因
                retry: true,
            });
        }

        Ok(Output::Pass {
            routes: Vec::new(), // 不选择命名分支，沿默认边继续
            data: serde_json::json!({"subject": account, "authenticated": true}), // 对应注册的输出字段
            identity: Some(Identity::new("company", account)), // 认证成功后的身份
            at: halo::pkg::time::now(), // 结果时间
        })
    }
}
```

`node.id` 用来读取当前节点的数据，`account` 和 `password` 来自已注册的固定字段。成功返回 `Identity` 后，后续节点可以继续使用这份身份；用户输入不通过时返回 `Output::Fail`，Pipeline 会按节点策略处理。Runner 只有在存储、网络或程序本身出错时才返回 `Error`。

自定义 Runner 可以读取节点配置：

```rust
// node.args 是发布配置中的非敏感参数。
let mode = node.args.get("mode").and_then(Value::as_str);
```

`node.args` 来自管理端保存的 PipelineConfig。它适合保存非敏感的行为参数；密钥、密码和 Token 应保存为 Secret 引用，由调用方解析。

用 `supports` 声明自己的处理范围，其余节点交给默认执行器。

```rust
// 把自定义 Runner 和默认 Services 组合成一个执行器。
let runner = Fallback::new(CompanyPassword, services);
```

这个组合不会复制一套登录流程，只替换节点执行者。Pipeline 仍然由同一份配置驱动。

## 7. 短信发送与第三方登录

### 7.1 自定义短信供应商

短信统一通过 `SmsSender` 门面，供应商只实现 `Sender`：

```rust
struct CompanySms;

impl Sender for CompanySms {
    // 这个示例没有连接短信供应商。真正的发送器可以省略此方法。
    fn simulated(&self) -> bool {
        true
    }

    fn send<'a>(
        &'a self,
        phone: &'a str,
        code: &'a str,
        ttl: u64,
    ) -> BoxFuture<'a> {
        Box::pin(async move {
            // 本地示例只校验参数。真实实现应调用供应商 API 并返回投递结果。
            // 日志中不要记录手机号和验证码。
            assert!(!phone.is_empty() && !code.is_empty() && ttl > 0);
            Ok(())
        })
    }
}

let sender = SmsSender::with(
    SmsConfig {
        enabled: true, // 开启发送通道
        ..SmsConfig::default()
    },
    CompanySms,
);
```

`Sender::send` 只关心目标手机号、验证码和有效期；供应商鉴权、请求签名和 HTTP 调用都封装在调用方实现里。`SmsSender::with` 把这个供应商接入统一短信门面，Pipeline 不需要知道供应商名称。

邮件也使用同样的替换边界。实现 `validator::sender::mail::Sender`，再通过 `SmtpSender::with` 注入；接口接收目标地址、主题、HTML 和纯文本，调用方可以接入自己的邮件 API、队列或内网服务，不需要改动 `Notify` 和 Pipeline。

腾讯云短信使用 API 3.0 `SendSms` 和 TC3-HMAC-SHA256。生产配置填写 `sdk_app_id`、`sign_name`、`template_code`、`access_key_id`、`access_key_secret` 和可选 `region`。开发环境可以注入 Mock `Sender`，生产环境建议启用严格发送失败策略。

短信和邮件发送步骤的固定输出为 `channel`、`target`、`scene`、`sent` 和 `simulated`。最后两个字段按下表读取。

| 发送情况 | sent | simulated |
| --- | --- | --- |
| 已交给启用的真实发送器，发送器返回成功 | true | false |
| 已调用显式标记的模拟发送器 | false | true |
| 通道关闭，非严格模式跳过 | false | false |

`sent` 只说明发送器接受了请求，实际送达以供应商回执为准。配置 `strict: true` 后，关闭的通道无法通过内置执行器预检。未注册的短信供应商即使关闭通道也会被拒绝。

应用启动或配置发布时可以先调用 `SmsSender::validate()` 和 `SmtpSender::validate()`。启用真实通道后，缺少供应商密钥、签名、模板、SMTP 账号或加密模式会立即返回错误，避免第一次登录时才发现配置问题。`encryption` 只接受 `tls`、`ssl`、`starttls` 和显式的 `none`。`none` 仅适合调用方明确控制的内网测试环境。

### 7.2 第三方登录

应用先决定需要哪些资料。**同一份授权码只使用一次**。选择下列一种入口即可。

| 需要什么 | 怎么调用 | 拿到什么 |
| --- | --- | --- |
| 判断谁登录了 | `exchange(...).await?` | 统一的 `Identity` |
| 同时要头像、昵称等 | `profile(...).await?` | 详细资料，再调用 `profile.identity()` 取身份 |
| 同时要第三方的其他用户字段 | 初始化时加 `.with_raw()`，回调时调用 `profile(...)` | 详细资料和可选的 `profile.raw` |

`Identity.provider` 标记来源，`Identity.subject` 保留身份源给出的用户标识。同一份外部资料可以反复调用 `profile.identity()`，这一步不发网络请求。只需要身份时，直接用 `exchange()`。它不会把原始资料带入 `Identity`。

| 来源 | 所需功能 | 回调时换取身份 | 主体取值 |
| --- | --- | --- | --- |
| GitHub | `social` | `github.exchange(code, redirect_uri).await?` | `id` |
| Google | `social` | `google.exchange(code, redirect_uri).await?` | `sub` |
| 微信 | `social` | `wechat.exchange(code).await?` | `openid` |
| 飞书 | `social` | `feishu.exchange(code).await?` | `open_id` |
| 企业微信 | `enterprise` | `wecom.exchange(code).await?` | `UserId` 或 `userid` |
| 钉钉 | `enterprise` | `dingtalk.exchange(code).await?` | 优先使用 `unionId`，未提供时取 `openId` |
| 外部 OIDC | `oidc` | `provider.exchange(code, redirect_uri, verifier, nonce).await?` | 已验签的 `sub`，来源为配置的 `issuer` |

表中每种方式都能把 `exchange` 换成 `profile`，参数相同。社交资料的用户标识保存在 `profile.openid`，企业和 OIDC 资料使用 `profile.subject`。转成 `Identity` 后统一读取 `identity.subject`。同一家厂商有多个独立应用或企业连接时，调用方还要保留自己的连接标识。

#### 只取 GitHub 身份

启动时创建并保留身份源实例。发起授权时，应用生成 `state`，将它和当前浏览器的登录请求关联并短期保存。回调时先处理授权失败的情况，再验证并一次性消费 `state`。下面的 `key` 由服务端根据当前登录请求确定，回调地址与发起授权时相同。

```rust
use halo::bridge::{Identity, Result, Secrets, State, factor::social::Github};

// 回调入口接收应用保存的身份源实例和短期存储。
async fn callback(
    github: &Github, store: &impl Secrets, key: &str,
    state: &str, code: &str, redirect_uri: &str,
) -> Result<Identity> {
    // 1. 核对回调与本次授权的关联。失败时不发送授权码。
    State::take(store, key, state).await?;

    // 2. Bridge 换取第三方令牌、读取用户资料，最后只返回身份。
    github.exchange(code, redirect_uri).await
}
```

#### 微信登录同时读取头像和 UnionID

```rust
use halo::bridge::{Result, factor::social::{Wechat, wechat}};

// 1. 服务端加载微信应用配置。仅在需要其他用户字段时开启 with_raw。
fn build(config: wechat::Config) -> Wechat {
    Wechat::new(config).with_raw()
}

// 2. 应用已经核对并消费了 state。只用授权码换取一次资料。
async fn details(wechat: &Wechat, code: &str) -> Result<()> {
    let profile = wechat.profile(code).await?;
    let identity = profile.identity();

    // 3. 微信的 subject 使用 openid。UnionID、头像和自定义字段都可能缺失。
    assert_eq!(identity.subject, profile.openid);
    let _union = profile.unionid.as_deref();
    let _avatar = profile.avatar.as_deref();
    let _language = profile.raw.as_ref()
        .and_then(|data| data.get("language"))
        .and_then(|field| field.as_str());

    // 4. 应用自行选择要保存的字段。这里不写数据库，也不输出用户资料。
    Ok(())
}
```

默认 `raw` 为 `None`，序列化时省略。仅需要头像或 UnionID 时无需开启。开启后，社交和企业身份源只保留用户资料响应，OIDC 只保留验签后的声明。Bridge 不返回换码响应，并会移除资料中常见的令牌、密钥和票据字段。上游还可能返回自定义的个人信息，应用应按需取值，避免把整个 `raw` 写入日志、Pipeline 或应用令牌。

### 7.3 复用 HTTP 客户端

最简单的用法是在启动时创建一次 `Github::new(config)`，供后续登录共用。第一次请求才创建 HTTP 客户端，默认连接和请求超时均为 15 秒。每次回调都重新创建身份源实例会失去这部分复用。

需要共享连接池、设置代理或配置证书时，可以传入应用自己的 `reqwest::Client`。下例使用 Bridge 的客户端构造函数，调用方无需额外声明 reqwest 依赖。

```rust
use halo::bridge::{Result, factor::social::{Github, Google, github, google}, pkg::http};
use std::time::Duration;

// 1. 应用启动时从自己的配置和密钥存储加载两套参数。
fn providers(gh: github::Config, google: google::Config) -> Result<(Github, Google)> {
    // 2. 创建一个客户端。clone 复用同一个连接池。
    let client = http::client(Duration::from_secs(10))?;
    let github = Github::new(gh).client(client.clone());

    // 3. 仅 Google 的每个请求改为 5 秒，GitHub 沿用 10 秒。
    let google = Google::new(google).client(client).timeout(Duration::from_secs(5));
    Ok((github, google))
}
```

未指定 `.timeout(...)` 时，沿用注入客户端的策略。显式设置时，单次请求最短 1 秒，连接阶段仍受客户端自身连接超时限制。一次登录可能发出多次请求。整个登录流程的截止时间由调用方管理。

只在网络策略相同的身份源之间共享客户端。应用负责选择可信地址、代理、重定向和证书策略，避免把某个身份源专用的认证头设为共享客户端的默认请求头。GitHub 的 `auth` 和 `api` 分别设置授权服务和资料服务。Google 的 `authorize`、`auth`、`userinfo` 分别设置授权地址、换码服务和资料地址。

### 7.4 复用外部 OIDC 配置和公钥

`Discovery` 保存签发方、授权地址、换码地址和公钥。应用可以在启动时读取并缓存一份，授权和回调共用。若只需要一次换码，`exchange()` 会自行读取配置和公钥。

```rust
use halo::bridge::{Result, factor::oidc::{Config, Discovery, Provider}};

// 1. config 来自服务端可信配置，包含预期的 issuer 和 client_id。
async fn load(config: Config) -> Result<(Provider, Discovery)> {
    let provider = Provider::new(config);

    // 2. 读取配置文档和 JWKS 公钥集合。Bridge 会检查签发方是否一致。
    let discovery = provider.discovery().await?;
    Ok((provider, discovery))
}
```

应用负责设置缓存有效期，并按身份源配置隔离缓存。可把 `Discovery` 序列化到服务端存储，公钥会一并保存。回调时从可信存储取出同一份配置，禁止从浏览器接收换码地址或公钥。

```rust
use halo::bridge::{Identity, Nonce, Pkce, Result, State, factor::oidc::{Discovery, Provider}};

// 仅供应用短期保存在服务端，不能把 verifier 发送给浏览器。
struct Pending {
    state: String,
    nonce: String,
    verifier: String,
}

// 1. 每次授权单独生成 state、nonce 和 PKCE 参数。只有配置与公钥可以复用。
fn begin(provider: &Provider, cached: &Discovery, redirect_uri: &str)
    -> Result<(String, Pending)> {
    let state = State::new();
    let nonce = Nonce::new();
    let (verifier, challenge) = Pkce::new();

    // 2. 拼出授权地址。应用保存 Pending，浏览器只跳转到 url。
    let url = provider.authorize_url_with(
        cached, &state, redirect_uri, Some(&nonce), Some(&challenge), Some("S256"),
    )?;
    Ok((url, Pending { state, nonce, verifier }))
}

// 3. 回调时，应用按本次登录请求从短期存储中原子取出 Pending，仅使用一次。
async fn finish(provider: &Provider, cached: &Discovery, pending: Pending,
    state: &str, code: &str, redirect_uri: &str) -> Result<Identity> {
    // 4. 先核对回调，再使用原来的 verifier 和 nonce 换码、验签。
    State::check(&pending.state, state)?;
    provider.exchange_with(
        cached, code, redirect_uri, Some(&pending.verifier), Some(&pending.nonce),
    ).await
}
```

- 需要详细资料时改用 `profile_with(...)`。读取身份时调用 `profile.identity()`，不再换码。旧版对已验证声明的直接转换可以使用 `provider.identity(&claims)`，这个方法本身不验签。
- 复用配置时，签发方不匹配会在发送授权码之前失败。已知密钥正常情况下只请求一次令牌接口。遇到未知的 `kid` 时，Bridge 再读取一次公钥，用原 ID Token 验签。仍找不到密钥就返回错误。签名或 nonce 错误不会触发重新换码。
- 本次读取的新公钥不会覆盖调用方传入的快照。应用按自己的更新策略替换缓存。旧快照如果未保存公钥，建议先重新读取配置。离线 `verify_id()` 只使用传入的公钥，不访问网络。
- 外部 OIDC 使用 RS256，令牌必须带有 `iss`、`aud`、`sub`、`exp` 和 `iat`。有多个受众时检查 `azp`。请求了 nonce 时要保存并传回预期值。PKCE 使用成对的 challenge 和 `S256`，回调时传入原始 verifier。
- 网络连接失败、请求超时或 HTTP 5xx 可返回 `Error::Transient`。若无法确认授权码是否已被使用，应用应重新发起授权，避免重复提交同一个授权码。

### 7.5 接入 Pipeline

应用自行决定启用哪些身份源，通过自己的 Runner 调用它们。默认 `Services` 不会自动绑定第三方账号。


运行 `cargo run --example provider_pipeline` 会启动本机模拟的 GitHub 接口。示例实际发起两次 HTTP 请求，先用授权码换取令牌，再使用令牌读取资料。登录成功后，示例用应用指定的用户编号签发令牌，检查来源仍为 `github`。它无需真实 GitHub 账号。`tests/provider_pipeline.rs` 还覆盖了 state 校验、后续因子和身份不一致拒绝。

一个 GitHub 登录节点的完整数据流可以这样理解：

```text
input(code, state)
  → verify(custom.github)
      读取当前节点 payload
      校验并单次消费 state
      调用 github.exchange(code, redirect_uri) 获取 Identity
      返回 Output::Pass
  → 后续审计、TOTP 或完成节点
  → Done
```

示例中的 Runner 只处理 `custom.github`。身份源和短期存储由应用长期持有，每次登录只传入本次请求的存储键和相应引用。

```rust
use halo::bridge::{Context, Kind, Node, Output, Runner, Secrets, State, factor::social::Github};

struct GithubLogin<'a, K> {
    // 复用启动时创建的身份源和存储。
    provider: &'a Github,
    secrets: &'a K,
    // 按本次浏览器登录请求选择存储键，回调地址从服务端配置读取。
    key: &'a str,
    redirect_uri: &'a str,
}

impl<K: Secrets> Runner for GithubLogin<'_, K> {
    // 其他节点继续交给应用配置的执行器。
    fn supports(&self, node: &Node) -> bool {
        matches!(&node.kind, Kind::Verify(kind) if kind == "custom.github")
    }

    async fn run(&self, node: &Node, context: &Context) -> halo::Result<Output> {
        // 当前节点的 payload 来自上一个 input 节点。
        let data = context
            .data
            .get(&node.id)
            .and_then(serde_json::Value::as_object)
            .ok_or(halo::Error::AuthFailed("Missing GitHub input".into()))?;
        let code = data
            .get("code")
            .and_then(serde_json::Value::as_str)
            .ok_or(halo::Error::AuthFailed("Missing GitHub code".into()))?;
        let state = data
            .get("state")
            .and_then(serde_json::Value::as_str)
            .ok_or(halo::Error::AuthFailed("Missing GitHub state".into()))?;
        // 匹配本次授权请求，拒绝过期、重复或不匹配的回调。
        State::take(self.secrets, self.key, state).await?;

        // 用一次授权码取得身份，后续流程不需要原始用户资料。
        let identity = self.provider.exchange(code, self.redirect_uri).await?;

        Ok(Output::Pass {
            routes: Vec::new(),
            // 只把后续流程需要的资料交给 Pipeline，不把 access_token 放进去。
            data: serde_json::json!({"subject": identity.subject}),
            identity: Some(identity),
            at: halo::pkg::time::now(),
        })
    }
}
```

这个 Runner 返回 `Output::Pass` 后，Pipeline 只负责继续执行后续节点。调用方在 `Done` 之后自行决定：

- 使用 `Identity.provider` 和 `Identity.subject` 查询自己的账号。
- 没有绑定时创建业务账号，或要求用户确认绑定。
- 保存第三方资料到自己的表。
- 签发应用 Token 或创建 Session。
- 按平台要求保存审计结果。若要求二次验证，应在本次登录返回 `Done` 前配置相应节点。

这些动作都不属于 Provider，也不属于 bridge 的默认 Services。

## 8. Secret、Effects 和超时

### 分开设置有效期

```rust
// 下面的时间都以秒为单位。只有 device_ttl 需要 enterprise 功能。
let services = Services::new()
    .code(180, 6)       // 短信和邮件共用六位验证码，三分钟内有效。
    .captcha_ttl(60)    // 人机校验通过后，返回给应用的短期凭证一分钟内有效。
    .device_ttl(90);    // 设备需要在九十秒内用随机数完成签名。
```

这三个有效期默认各为 300 秒。图片或滑块本身的有效期由 `issuer::Captcha::new` 决定。校验器内部记录通过状态的时长由 `verifier::Captcha::ttl` 决定。

### 引用密钥与协调外部操作

页面或 Pipeline JSON 中只保存 Secret 引用：

```rust
// 只生成 Secret 引用，不读取也不暴露真实密钥。
let reference = halo::bridge::secret("sms.tencent.secret");
```

这段代码生成的是配置引用，例如 `{"$secret":"sms.tencent.secret"}`，不是读取真实密钥。真实值由调用方的 `Resolve` 或 Runner 从环境变量、密钥服务或数据库读取。

真实值由调用方的 `Resolve` 或 Runner 从自己的密钥系统读取，不能把短信密钥、SMTP 密码、TOTP Secret 或私钥写入页面配置。

副作用节点可以配置只执行一次：

```rust
// 在同一次登录中只执行一次。跨进程执行时默认使用 Run ID 和节点 ID 组合成键。
let audit = Node::effect("audit", "audit").once(true);

// 为这次登录中的发送动作取名。相同配置用于下一次独立登录时会重新发送。
let send = Node::effect("send", "sms.send").idempotency("login_sms");
```

`once(true)` 默认采用节点 ID。`idempotency` 可以改用调用方指定的动作名。两者都只在当前 Run 内去重，同一次登录中的不同动作要使用不同名称。使用外部存储时，`Effects::key` 默认组合 Run ID 和动作名。只有不同登录确实属于同一笔业务操作时，才由应用覆盖此方法，按可信的操作编号和动作名生成共享键。

跨进程运行时，实现 `Effects`，并让 `begin(key, timeout)` 在自己的存储中原子占用 Key。返回 `New { lease }` 表示当前进程拿到执行租约，返回 `Busy` 表示其他进程仍在执行，返回 `Done` 表示已经有完成结果。存储必须把 `timeout` 写入租约过期时间，进程崩溃后才能重新接管；`complete(key, lease, effect)` 和 `cancel(key, lease)` 只能由持有相同 lease 的执行者成功。Pipeline 不绑定 Redis、数据库或具体 async runtime。

节点的 `timeout` 会作为副作用租约时长，并在 Runner 返回后检查已用时间。要中断一个一直不返回的异步任务，调用方仍需在自己的 runtime 中包裹 Runner；bridge 不持有 runtime，也不会替调用方取消任务。没有配置节点 `timeout` 时，副作用租约默认 60 秒。`retries` 同时限制可重试的认证失败、超时和暂时性错误。次数耗尽后，该分支按失败处理。

一个 `Effects` 存储至少要保证：同一个 key 只能有一个有效 lease；过期 lease 可以被新执行接管；旧 lease 不能提交 `complete` 或 `cancel`；完成结果在后续重复执行时返回 `Done`。这套规则由调用方在 Redis、数据库或其他原子存储中实现。

## 9. Device 和 Passkey

Device 提供 RSA-SHA256 nonce 证明、启停、时间窗口和单次 nonce 消费。调用方保存设备公钥和状态，并在 Store 中实现 `save`、`find`、`update` 和 `revoke`。

Passkey 提供 WebAuthn 注册、认证、计数器条件更新和凭证状态更新。认证 state 的单次保存和消费由调用方通过 `Secrets` 完成。

SAML 使用 `saml-rs` 提供协议解析和签名校验。`SamlAuth::new` 只接受配置和 IdP 元数据，不维护用户或会话。`start` 返回浏览器要提交的 `Dispatch` 和可序列化的 `Tracker`；调用方把 tracker 存在自己的短期认证状态中，回调时传给 `check_state`。IdP 主动登录使用 `check`。两个校验入口都必须传入调用方实现的原子重放缓存，没有缓存就不会接受响应，避免同一断言被重复使用。

```rust
use halo::factor::enterprise::{Dispatch, SamlAuth, Trust};
use saml::InMemoryReplayCache;
use std::time::SystemTime;

let saml = SamlAuth::new(&halo::bridge::factor::enterprise::saml::Config {
    idp_entity_id: "https://idp.example.com/metadata".into(),
    idp_sso_url: "https://idp.example.com/sso".into(),
    metadata: idp_metadata.into(),
    trust: Trust::Signed { certs: vec![idp_metadata_signing_cert.into()] },
    sp_entity_id: "https://app.example.com/metadata".into(),
    sp_acs_url: "https://app.example.com/saml/acs".into(),
})?;
let (dispatch, tracker) = saml.start(Some("login-transaction"))?;
// 发起跳转前保存关联信息，两种响应方式都需要它。
save_tracker(tracker)?;
match dispatch {
    Dispatch::Post { action, fields } => {
        // 调用方把 action 和 fields 渲染为自动提交表单。
        submit_post(action, fields)?;
    }
    Dispatch::Redirect(url) => redirect(url),
}

let tracker = load_tracker()?;
let mut replay = InMemoryReplayCache::new();
let assertion = saml.check_state(
    saml_response_xml.as_bytes(),
    SystemTime::now(),
    &tracker,
    &mut replay,
)?;
let identity = assertion.identity();
// identity 交给调用方决定如何绑定、授权或签发 Token。
let _ = identity;
```

生产环境使用 `Trust::Signed` 并传入调用方固定的 IdP 元数据签名证书。`Trust::Unsigned` 只用于明确的兼容场景。bridge 不保存 IdP 元数据，也不替调用方维护用户绑定。

Token 撤销记录只使用 Token 的摘要作为存储键，不把完整 Token 写入 `Secrets` 的键名。调用方仍负责给撤销记录设置与 Token 剩余有效期一致的 TTL。

LDAP 配置支持 `timeout`，单位为秒，默认 8 秒，用于限制连接和 LDAP 操作等待时间。

外部登录结果中的 `Identity.subject` 来自身份源。设备和 Passkey 的 `provider` 和 `subject` 来自调用方确认的身份。请在认证流程中使用一致的身份标识，等流程完成后再为应用令牌选择主体。

## 10. 其他公共能力示例

### 10.1 Token

#### 应用决定用户编号，Bridge 可以保留登录来源

假设 GitHub 和微信都返回用户编号 `42`。两次登录可能来自不同的人，也可能是同一个人绑定了两个登录方式。由应用确认对应的账号，再把选定的用户编号写入签发用的 `Identity.subject`。Bridge 会把它原样写入 `sub`。

| 本次登录 | 应用选定的 `sub` | 启用来源后读到的 `provider` |
| --- | --- | --- |
| GitHub 用户 `42` | `user-10001` | `github` |
| 微信用户 `42`，应用确认是另一个账号 | `user-10002` | `wechat` |
| 微信用户 `87`，应用已确认属于第一个账号 | `user-10001` | `wechat` |

同一签发方应给不同账号分配不同的 `sub`。如果两次都传入 `42`，即使来源不同，两次签发的 `sub` 也都会是 `42`。Bridge 不会拼接前缀、创建账号或保存绑定关系。

#### 签发和读取

默认省略 `provider`。应用需要知道本次登录来源时，在签发器上调用一次 `.with_provider()`。来源会随令牌发给接收方，只填写可以公开给对方的标识。

```rust
use halo::bridge::{Identity, token::Token};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. 示例模拟已验证的 GitHub 身份。实际接入时先确认登录完成并满足应用要求，
    //    再读取 run.context.identity。不要直接采用浏览器提交的 provider 或 sub。
    let external = Identity::new("github", "42");

    // 2. 应用已经确认对应账号。另建签发用的身份，保留流程中的 GitHub 用户编号。
    let application = Identity::new(&external.provider, "user-10001");

    // 3. 从服务端读取签名密钥。此示例使用 HS256，请配置至少 32 字节的随机密钥。
    //    halo 是签发方，访问令牌有效 900 秒，刷新令牌从首次签发起有效 86,400 秒。
    let secret = std::env::var("HALO_SIGNING_SECRET")?;
    let token = Token::new(secret, "halo", 900, 86_400).with_provider();

    // 4. halo-console 是接收令牌的应用。此处没有申请 OIDC 授权范围。
    let (access, refresh) = token.issue_identity("halo-console", &application, None)?;

    // 5. 接收方用自己的应用 ID 验签，再读取主体、来源和签发方。
    let claims = token.verify_access("halo-console", &access)?;
    assert_eq!(claims.sub, "user-10001");
    assert_eq!(claims.provider.as_deref(), Some("github"));
    assert_eq!(claims.iss, "halo");

    // 6. 这里仅验证刷新令牌。实际换发请使用下文的 Flow::refresh_token。
    let saved = token.verify_refresh("halo-console", &refresh)?;
    assert_eq!(saved.sub, claims.sub);
    assert_eq!(saved.provider, claims.provider);
    Ok(())
}
```

- `iss` 表示谁签发了应用令牌。`provider` 表示用户这次在哪里完成认证。比如外部 OIDC 登录的来源可以是外部签发方的网址，应用令牌的 `iss` 仍为 `halo`。
- `audience` 表示哪个应用可以接收令牌，通常使用 OIDC 的 `client_id`。验签时传入服务端预期的应用 ID。
- `Token::issue` 接收 `User`，其来源固定为 `local`。保留外部来源时请传入 `Identity`，使用 `issue_identity` 或只签发访问令牌的 `issue_access`。开启来源后，空串和纯空白来源会被拒绝。
- 验签端无需开启 `with_provider()`。已携带来源的令牌可直接读取 `claims.provider`，缺失时为 `None`，表示来源未知。

#### 授权码和刷新

1. 应用先调用 `Flow::validate_authorize_request` 检查客户端、回调地址和申请的范围。完成认证和授权后，把上例的 `application` 传给 `Flow::issue_code_with_nonce`。此时就应选定应用的 `sub`。
2. 用 `Flow::exchange` 换取令牌。开启来源后，Access Token、获准签发的 Refresh Token 和请求了 `openid` 时签发的 ID Token 都会保留同一个 `sub` 和 `provider`。
3. 用 `Flow::refresh_token` 换发。Bridge 只从已验签的刷新令牌继承主体和来源，客户端不能在刷新请求中更换它们。旧令牌缺少来源时仍省略该字段。需要确认来源时由应用要求重新登录。
4. 初次签发和刷新服务应使用相同配置。关闭来源后，新签发的令牌会省略来源。沿用这份新令牌继续刷新，即使再打开开关也无法找回原来的来源。调用方提供的 `Secrets::claim` 保证每份刷新令牌只能成功换发一次，轮换不会延长原定的绝对期限。

运行 `cargo run --example provider_pipeline` 可以在本机验证从 GitHub 回调到应用签发和验签的完整示例。授权码换发和刷新测试见 [tests/bridge/provider.rs](tests/bridge/provider.rs)。

#### RSA 密钥轮换

应用把当前公钥和仍需验签的旧公钥一起交给 `with_rsa_keys`。签发使用当前密钥的编号 `kid`，验签时按令牌头部的 `kid` 选择公钥。密钥生成、保存、下线和公钥发布由调用方负责。

```rust
use halo::bridge::{Identity, token::{JwksResponse, Token}};

// 1. current_jwk 和 previous_jwk 是应用已加载的两把公钥。
let keys = JwksResponse::new(vec![current_jwk, previous_jwk]);

// 2. 用当前私钥签发，key-current 要与对应公钥的 kid 一致。
let token = Token::with_rsa_keys(
    "halo",
    900,
    86_400,
    current_private_pem,
    "key-current",
    keys,
)?.with_provider();

// 3. 这里演示本地用户。只签发访问令牌，随后按应用 ID 验签。
let identity = Identity::new("local", "user-10001");
let access = token.issue_access("halo-console", &identity, None)?;
let claims = token.verify_access("halo-console", &access)?;
assert_eq!(claims.provider.as_deref(), Some("local"));
```

缺少 `kid`、未知 `kid`、重复 `kid` 或活动 `kid` 不在公钥集合中的配置都会被拒绝。旧公钥从集合中移除后，使用旧密钥签发的 Token 也会停止通过校验。

### 10.2 Magic Link

签发、检查和单次消费由两个模块分别负责。下面示例只展示不涉及存储的签发和检查；生产环境使用 `verifier::Magic::take` 配合调用方的 `Secrets` 原子消费：

```rust
use halo::bridge::{magic, validator};

let config = magic::Config {
    base_url: "https://login.example/magic".into(),
    signing_secret: "replace-with-a-random-secret-at-least-32-bytes".into(),
    ttl: 900,
};
let (token, url) = validator::issuer::Magic::issue(
    config.clone(),
    "alice@example.com",
    Some("account-42"),
    "login",
)?;
let payload = validator::verifier::Magic::verify(config, &token)?;
assert_eq!(payload.email, "alice@example.com");
// 把 url 交给应用的邮件通道，避免把完整登录链接写入日志。
assert!(url.starts_with("https://login.example/magic"));
```

### 10.3 Captcha

使用 `Services` 时，签发节点必须指定 `captcha.image`、`captcha.slider`、`captcha.rotate` 或 `captcha.click`。校验节点可以指定相同类型，也可以使用 `captcha` 校验已签发的任一类型。下例演示直接调用签发与校验模块。

```rust
use halo::bridge::validator::{issuer::Captcha as Issue, verifier::Captcha, captcha::{Kind, Answer}};

let challenge = Issue::default().issue(&secrets, Kind::Slider).await?;
// 页面根据 challenge.slider 展示滑块，用户提交 offset_x 后进入下面的校验。
Captcha::default().verify(&secrets, &Answer {
    id: challenge.id.clone(),
    captcha_type: Kind::Slider,
    text: None,
    offset_x: Some(offset_from_page), // 读取页面实际提交的位置。
    angle: None,
    points: None,
}).await?;
let pass = Issue::default().token(&secrets, &challenge.id, 300).await?;
// 下一次请求中消费通过凭证。相同凭证只能成功使用一次。
assert!(Captcha::default().take(&secrets, &pass).await?);
```

`secrets` 是调用方实现的 `Secrets`；bridge 不规定验证码 Key 的租户、应用或平台命名方式。

### 10.4 邮件发送

邮件通道和短信通道使用相同的替换方式：

```rust
use halo::bridge::validator::sender::mail::{Sender, SmtpConfig, SmtpSender};

struct CompanyMail;
impl Sender for CompanyMail {
    fn send<'a>(&'a self, to: &'a str, subject: &'a str, html: &'a str, text: Option<&'a str>)
        -> halo::bridge::validator::sender::mail::BoxFuture<'a>
    {
        Box::pin(async move {
            // 在这里调用调用方自己的邮件 API 或消息队列。
            println!("mail {to}: {subject} ({html}/{text:?})");
            Ok(())
        })
    }
}

let mail = SmtpSender::with(SmtpConfig { enabled: true, ..SmtpConfig::default() }, CompanyMail);
```

这些示例和前面的账号密码、手机号验证码、TOTP、Passkey、风险分支、All/Any、Provider、Effects 示例共同覆盖主要公共入口；可运行组合示例位于 `examples/`，协议边界和失败场景位于 `tests/`。

## 11. 错误处理

认证请求不要把所有错误都转换成成功响应：

```rust
match pipeline.run(&mut run, &runner).await? {
    Progress::Need { node, fields, .. } => {
        // 返回下一步需要的输入字段
        println!("need {node}: {fields:?}");
    }
    Progress::Retry { node, reason } => {
        // 保留短期 Run，提示重新输入或重新执行
        println!("retry {node}: {reason}");
    }
    Progress::Deny { node, reason } => {
        // 删除 Run，记录失败审计，不签发应用 Token
        println!("deny {node}: {reason}");
    }
    Progress::Done => {
        // 按应用要求检查已通过的验证和身份，单独的发送流程也会结束。
        println!("pipeline completed");
    }
}
```

未知能力码、未知路由、错误参数、非法回边和超出执行限制都会返回错误或 `Deny`。调用方应将详细错误写入内部日志，对外只返回统一的登录失败提示。

## 12. 运行示例

仓库中的示例可以直接查看完整节点组合：

```bash
# 不启用可选功能，只提供用户查询，执行一次密码登录。
cargo run --no-default-features --example services
# 模拟生成 TOTP 绑定链接、确认首个动态码和后续登录。
cargo run --example totp
# 运行线性认证流程示例。
cargo run --example pipeline_linear
# 运行风险分支和 All/Any 示例。
cargo run --example pipeline_graph
# 运行逐步校验和拒绝示例。
cargo run --example pipeline_runner
# 运行自定义认证和 Fallback 示例。
cargo run --example pipeline_custom
# 运行本地模拟的 GitHub 登录，签发应用令牌并核对身份来源。
cargo run --example provider_pipeline
# 运行自定义短信供应商示例。
cargo run --example sender_custom
```

这些命令都在 bridge 仓库根目录执行；它们只演示 Pipeline 和能力组合，不会连接真实用户库或真实短信网关。

- `services` 演示只注入用户查询的密码登录。
- `totp` 演示自定义绑定参数和服务端时间容差。
- `pipeline_linear`：手机号加滑块和短信验证码、密码加 TOTP。
- `pipeline_graph`：风险分支、`Join::All` 和 `Join::Any`。
- `pipeline_runner`：逐步执行账号密码校验，分别验证通过和拒绝。
- `pipeline_custom`：自定义用户名密码和 `Fallback`。
- `provider_pipeline` 演示 GitHub 回调、state 校验、Pipeline 认证，以及如何用应用选定的主体签发带来源的令牌。
- `sender_custom`：自定义短信供应商。

## 13. 验证项目

```bash
# 检查 Rust 格式。
cargo fmt --all -- --check
# 检查 workspace 编译。
cargo check --workspace
# 执行全部测试。
cargo test --workspace --all-targets
# 执行严格 Clippy 检查。
cargo clippy --all-targets --all-features -- -D warnings
# 执行 Pipeline 基准。
cargo bench --bench pipeline
# 执行密码、TOTP、Token、Provider 和 Sender 基准。
cargo bench --bench security
```

- `fmt`：检查 Rust 格式。
- `check`：检查 workspace 是否能够编译。
- `test`：执行 Pipeline、协议、Provider 和存储契约测试。
- `clippy`：检查命名、错误处理和 Rust 代码质量。
- `bench`：测量 Pipeline 状态推进性能，不代表外部短信、数据库或网络耗时。

`bridge` 不管理 HTTP 路由、Session、RBAC、业务用户、租户关系、组织目录和 OIDC UserInfo 端点；这些由应用层组合。

## 14. 注册、取消和数据边界

`Cards::add`、`Cards::arg` 和 `Cards::version` 是公开的能力注册接口。应用启动时把内置能力和自己的 `custom.*` 能力加入 `Cards`，发布配置时调用 `compile_with`；未知能力、未知参数、类型不匹配或版本不一致都会被拒绝。`Cards` 只描述允许配置什么，不执行节点。

`Services` 只绑定固定内置能力码。调用方扩展或替换单个能力时实现自己的 `Runner`，再使用 `Fallback::new(custom, services)` 组合，不需要复制整个 `Services`。无法处理的节点按 `supports` 和能力版本选择执行器。认证拒绝不会转交备用执行器。每次登录只加载已经发布的 Pipeline，能力表在应用启动时建立。

节点 `timeout` 用于判断执行是否超时。发送和审计等 `Effect` 已明确返回成功时，即使耗时超过阈值也提交成功结果，避免因为超时重复执行。若进程中断、外部租约失效或供应商没有明确回复，Bridge 无法确定外部动作是否成功。此时调用方应通过供应商的操作编号核实结果，再决定是否重试。调用方可以使用 `Pipeline::execute_until` 传入自己的 `deadline` 和取消信号；执行前已取消或超过截止时间会返回 `Retry`。节点一旦提交，调用方就会收到实际结果。运行中的网络请求由调用方运行时中断。带 `once` 或 `idempotency` 的副作用节点使用 `Effects` 租约，调用方存储负责原子占用、完成、取消和过期接管。

`Context`、节点输入、Evidence 和可恢复 `Run` 有 JSON 大小、深度、字段数和字符串长度限制；Provider JSON 使用 `pkg::http::json` 限制响应体大小。对有明确类型边界的 API，使用 `Sensitive<T>` 标记密码、验证码、Token 和 Secret；JSON 状态仍会执行字段清理，作为最后一道保护。持久化前先把下次仍需使用的短期数据交给调用方安全存储，然后用 `Run::clear` 清除敏感值并设置存储 TTL。清理掉尚未校验的输入后，后续执行会重新请求输入。

包含客户端密钥、SMTP 密码、短信密钥、LDAP 密码、Token、授权码或 Passkey 状态的公共模型不提供默认 `Debug` 输出，避免调用日志意外打印认证材料；需要记录时只记录主体、Provider、节点和结果等非敏感摘要。

风险节点读取 `RiskContext` 和 `UserHistory`。正常时走 `allow`，需要二次验证时走 `mfa`，明确阻断时返回 `Deny`。调用方可以把 `mfa` 接到 TOTP、Passkey 或短信节点。频控和锁定使用同一个可替换的 `Limits` trait，但方法语义分开。`allow` 检查当前节点的执行窗口和已有锁定，`count` 统计认证失败并返回锁定决策，`reset` 清除认证成功后的连续失败状态。存储故障等运行错误不会计入用户的失败次数。校验节点进入 `Retry` 后需要重新提交输入。调用方可以为发送频控和认证锁定使用不同的 key 或不同的存储。重认证由 `rules::Reauth` 表达，身份、租户和策略存储仍由调用方负责。
