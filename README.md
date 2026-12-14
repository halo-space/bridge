# bridge

Bridge 是一个面向企业登录认证的 Rust 能力库。它提供密码、短信验证码、邮箱验证码、TOTP、Passkey、社交登录和企业身份源等能力，并提供可组合的登录流程。

[使用手册](https://github.com/halo-space/bridge/blob/main/USAGE.md) · [升级到 0.7.0](https://github.com/halo-space/bridge/blob/main/USAGE.md#升级到-070) · [0.6.0 旧版手册](https://github.com/halo-space/bridge/blob/77206f61b4963bb1ccd21910c0be48073b0c8cf7/USAGE.md)

0.7.0 调整了异步接口、Passkey 和设备的身份来源，以及限流和发送去重的存储键。升级前请按迁移说明处理存量数据。

```toml
[dependencies]
halo = { package = "halo-bridge", version = "0.7" }
```

默认启用 `full` feature。只需要核心 Pipeline、类型和算法时，可以使用 `default-features = false`；邮件、短信、社交、企业、Passkey 和外部 OIDC Provider 能力分别由 `mail`、`sms`、`social`、`enterprise`、`passkey`、`oidc` feature 控制。

```rust
use halo::bridge::{Context, Node, Pipeline};
```

Bridge 只负责身份认证和协议能力。业务用户、角色、权限、应用 Session、组织目录和具体数据库由调用方负责。

## 读懂登录结果

- 登录流程返回 `Done` 后，先确认 `run.context.identity` 和应用要求的验证步骤。单独发送短信也可以执行完毕。
- 签发应用 Token 时，由应用选定 `sub`。需要区分 GitHub、微信等登录来源时，调用 `Token::with_provider()`，验签后读取 `claims.provider`。详见[签发和刷新示例](USAGE.md#101-token)。
- `AuthResult` 记录身份、认证方式和时间。短信验证码返回 `Method::Sms`，邮箱验证码返回 `Method::Email`。手机号或邮箱加密码都返回 `Method::Password`。
- Pipeline 决定验证顺序。用户可以输入账号和 TOTP 直接登录，也可以在密码验证后只提交动态码。短信验证码输错后，按 `Need.fields` 重新提交缺少的字段。
- TOTP 的算法、位数和周期随用户绑定保存。`Services::totp` 单独设置服务端允许的时间偏差。见[绑定与登录示例](examples/totp.rs)。
- 密码被锁定时，`Any` 可以改用短信等备用方式。若流程要求密码必须通过，当前登录会停止。只有调用方能决定是否锁定整个账号。
- 收到 `Progress::Retry` 时，匹配 `Reason::Limited { retry_after }` 可读取等待秒数。密码错误和验证码错误分别是 `InvalidCredentials` 和 `InvalidCode`。
- 风险判断为 `Block` 时，即使失败审计写入成功，流程仍返回 `Deny`。普通验证失败可以尝试已配置的 `Any` 备用方式。
- 通知结果用 `sent` 和 `simulated` 区分已提交、模拟和跳过。供应商是否最终送达要看回执。

## 目录

```text
src/
├── factor/                 # 完整登录因子
│   ├── basic/              # 密码、邮箱验证码、短信验证码、TOTP、Magic Link
│   ├── social/             # GitHub、飞书、Google、微信
│   ├── enterprise/         # LDAP、SAML、企业微信、钉钉
│   ├── oidc/               # 外部 OIDC Provider 和 OAuth/OIDC 流程
│   │   └── provider/       # 外部 OIDC 身份源
│   └── passkey.rs          # Passkey 因子入口
├── validator/              # 登录过程中临时使用的信息：生成、发送和检查
│   ├── issuer/
│   │   └── captcha/      # 图形、滑块、旋转、点选验证码签发
│   ├── sender/
│   │   └── sms/          # 短信门面、阿里云、腾讯云和未知供应商错误适配
│   └── verifier/         # 验证码、TOTP、Passkey 等校验
├── types/                  # 身份、认证结果、用户、OAuth、因子模型
│   ├── passkey.rs          # 持久化 Passkey 模型
│   └── device.rs           # 持久化 Device 模型
├── store/                  # 调用方需要实现的存储接口
├── token/                  # 登录 Token 和公钥信息
├── rules/                  # 密码、锁定、重认证规则
├── pkg/                    # 密码、TOTP、恢复码、RSA 等算法
├── pipeline/               # 统一登录流程：节点、顺序、分支和执行状态
│   ├── model.rs            # 节点、上下文、事件和执行器接口
│   ├── run.rs              # 可恢复运行状态和进度
│   ├── engine.rs           # 开始流程和提交节点结果
│   ├── graph.rs            # 检查图、回边和节点上限
│   ├── route.rs            # 分支选择和汇聚
│   ├── contract.rs         # 输入和输出字段检查
│   ├── execute.rs          # 调用 Runner 和处理重试
│   ├── effect.rs           # 单次副作用和调用方的租约
│   ├── restore.rs          # 恢复已保存的 Run
│   ├── config.rs           # 注册能力和编译配置
│   ├── schema.rs           # 生成页面配置说明
│   └── services/           # 内置认证能力的执行实现
├── audit.rs                # 安全审计事件模型
├── risk.rs                 # 风险评分和阻断决策
└── error.rs                # 统一错误类型
```

根目录 `examples/` 提供 Pipeline 组合和执行示例。

`factor/oidc` 放 OAuth/OIDC 登录协议和外部身份源。`factor/enterprise` 放 LDAP、SAML、企业微信和钉钉等企业身份源。

## 核心边界

`factor` 表示一种完整的登录方式，例如密码登录或 GitHub 登录。`validator` 负责登录过程中会短时间使用的安全信息，例如验证码、TOTP 校验结果、Passkey 浏览器验证请求和 Magic Link。`pkg` 放密码、RSA、TOTP 等底层算法。`token` 负责签发和校验登录后的 Token。`store` 只规定调用方需要提供哪些读写接口。验证码失败次数依赖 `Secrets::incr` 的原子递增，存储不支持时验证码校验会返回错误。

`state`、`nonce` 和 PKCE 是 OAuth/OIDC 登录过程中防伪造和防重复使用的参数，放在 `factor/oidc`，不属于普通验证码模块。

模块路径说明职责。例如，`validator::issuer::Captcha` 生成验证码，`validator::verifier::Captcha` 校验验证码。

### 第三方登录

GitHub、Google、微信、飞书、企业微信、钉钉和外部 OIDC 都可以直接取得 `Identity`。应用负责保存业务用户和绑定账号。

- 只需要身份时用 `exchange()`。还需要头像等资料时改用 `profile()`，然后调用 `profile.identity()`，同一个授权码只用一次。
- 默认不保留用户资料原文。按需开启 `with_raw()`。不要把整份资料写入 Pipeline 或日志。
- 启动时创建身份源并复用，或通过 `client()` 传入应用的 HTTP 客户端。外部 OIDC 可用 `authorize_url_with()` 和 `exchange_with()` 共享应用保存的配置和公钥。

参阅[使用手册](USAGE.md#72-第三方登录)和[本地 GitHub 登录示例](examples/provider_pipeline.rs)。

## 能力状态

| 能力 | 状态 | 当前范围 |
| --- | --- | --- |
| 账号、邮箱、手机号密码 | 已实现 | `factor/basic/password` |
| 邮箱、短信、TOTP 登录 | 已实现 | `factor/basic/code` |
| 图形、滑块、旋转、点选验证码 | 已实现 | `validator/issuer/captcha` 生成，`validator/verifier/captcha` 检查 |
| 恢复码和 Magic Link | 已实现 | `validator` 和 `factor/basic/magic` |
| GitHub、飞书、Google、微信 | 已实现 | 授权地址、授权码交换、资料转换 |
| LDAP | 已实现 | 服务账号绑定、用户搜索、密码绑定、Identity 输出 |
| SAML | 已实现 | 企业单点登录、签名检查、时间检查和防重复使用；校验时需要调用方提供原子重放缓存 |
| 企业微信、钉钉 | 已实现 | 授权码交换和 Identity 输出 |
| OIDC Authorization Code | 已实现 | 授权码、PKCE、state、nonce、客户端校验、统一 Identity、TokenResponse、ID Token、Refresh Token 单次轮换、绝对有效期和撤销校验 |
| UserInfo、Introspection、隐式授权 | 边界已确定 | Bridge 不维护业务用户；应用层可以用 Token 校验结果自行返回用户信息；只支持授权码 + PKCE |
| Passkey / WebAuthn | 已实现 | 注册、登录、设备状态和计数器更新；凭证和短期认证状态由调用方保存，bridge 默认限制单个 state 为 256 KiB |
| Device | 已实现 | RSA-SHA256 nonce 证明、启停、时间窗口和 `Devices` 存储契约 |
| Pipeline | 已实现 | 支持输入、检查、风险评分、签发、发送、校验、审计、内置 `Services` 执行绑定、路由分支、All/Any 汇聚、有限循环、上下文传递、重试、拒绝和暂停继续 |
| 风险决策和审计模型 | 已实现 | 由调用方负责持久化和策略接入 |

## 类型和存储

公共模型位于 `types/`。

```rust
pub struct Identity {
    pub provider: String,
    pub subject: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub name: Option<String>,
}
```

存储接口位于 `store/`，由调用方实现。它们只说明 Bridge 需要哪些操作，不要求调用方使用某种数据库：

```rust
pub trait Users { /* 用户身份和凭证读取 */ }
pub trait Clients { /* OAuth/OIDC 客户端读取 */ }
pub trait Secrets { /* 临时材料和原子消费 */ }
pub trait Factors { /* TOTP 绑定读取 */ }
pub trait Passkeys { /* Passkey 保存、查询和计数器更新 */ }
pub trait Devices { /* 设备保存、查询、更新和撤销 */ }
pub trait Events { /* 审计事件写入 */ }
pub trait Limits { /* 发送、验证频控和失败锁定 */ }
```

`Passkeys::update` 会带上旧计数器，只有旧值匹配时才允许更新，用来防止同一个 Passkey 被并发重复使用。`Secrets::take_if` 用于“检查内容并立即删除”，这两个动作必须在存储中一次完成，不能拆成两个并发不安全的操作。

`Services` 提供一组可选的内置节点。调用方可以用自己的 `Runner` 实现任一登录方式，也可以通过 `Fallback` 只替换部分节点。

仅密码登录时，`Services::new().users(users)` 即可，关闭默认 feature 也能运行。自定义密码算法通过 `.codecs(codecs)` 接入。发送短信只需开启 `sms` 并注入 `.sms(sender)` 和验证码存储，邮件可以独立配置。详见[可运行的密码登录示例](examples/services.rs)和[依赖对照表](USAGE.md#按节点选择依赖)。

带有限流规则的内置节点必须接入有效的 `Limits`。缺少依赖或传入 `Noop` 时，`cards.run` 会报告相关节点，运行时也会拒绝执行。调用方通过 `.limits(store)` 注入 `Limits`，在节点 `args` 中配置 `limit` 和 `window`，按需添加 `lock`。`allow` 在执行前检查频率和已有锁定，`count` 在凭证校验失败后统计次数，`reset` 在该方式验证成功后清零。存储和网络故障不计入用户失败次数。详见[限流、认证方式锁定和账号锁定](USAGE.md#11-注入频控和锁定)。

页面配置使用固定能力码；自定义能力使用 `custom.*` 命名空间，例如 `custom.card`，并且必须先注册后才能被页面引用。

使用 `cards.run(&pipeline, &services)` 检查普通登录入口。若流程一开始就要用已确认的身份校验 TOTP，请用 `cards.run_with(&pipeline, &services, &context)` 预检。详见[按节点选择依赖](USAGE.md#按节点选择依赖)。

声明了输入字段的检查、签发和执行节点只接收指定字段。缺少必填字段或类型不符时，Pipeline 会在调用 Runner 之前报错。用户输入通过 `Event::Input` 提交。`Pipeline::run` 自动推进可执行节点，遇到尚未提交的 `Input` 或 `Verify` 节点才返回 `Progress::Need`。

页面配置通过 `PipelineConfig` 编译，并使用 `Cards` 校验固定能力码；自定义能力例如 `custom.card` 必须先注册。节点的 `args` 会传给用户自己的 `Runner`。

`Input` 节点也需要注册能力码。编译时，Bridge 将 `Card.fields` 写入 `Node.input`。页面按 `Progress::Need.fields` 收集输入，保存节点时只引用能力码。

`Cards::schema()` 会生成页面编辑器需要的字段说明：可以选择哪些能力、每个能力需要哪些固定输入字段和参数、会返回哪些输出字段，以及哪些字段必须保密。输入字段和输出字段在能力注册时固定，Pipeline 配置只引用能力码，不再重复保存输入字段列表。编译配置时会检查参数类型、未知参数和保密引用。页面里只保存类似 `secret("...")` 的引用，真实密钥由应用层读取。

发布配置前可以调用 `Cards::run` 检查当前执行器是否支持所有步骤；它只做发布前检查，真正登录仍由 `Pipeline::run` 执行。

恢复时，Bridge 会检查图、步数上限和使用到的能力定义。应用可以保留原配置供旧流程完成，或者让用户重新开始。`Context` 用来传递本次请求、客户端平台和身份源信息。

所有可替换节点都通过 trait 扩展。内置短信使用 `SmsSender` 门面和 `Sender` 适配器；腾讯云使用 API 3.0 `SendSms` 与 TC3-HMAC-SHA256，其他供应商可以实现 `Sender` 后通过 `SmsSender::with` 接入。Pipeline 的自定义节点使用 `Runner`，可通过 `Fallback` 在保留内置能力的同时增加自己的社交、企业或业务认证逻辑。

## 登录过程中使用的安全信息

这里的“安全信息”指登录时临时使用的一段内容，不是业务用户资料。例如：

| 信息 | 用户看到什么 | Bridge 做什么 | 成功后怎么处理 |
| --- | --- | --- | --- |
| 图形、滑块、旋转、点选验证码 | 一张图片或一个操作题 | 生成题目并检查答案 | 通过后继续当前登录流程 |
| 短信或邮箱验证码 | 手机或邮箱收到的数字 | 生成数字、交给发送通道、检查用户输入 | 验证码只能使用一次，过期后失效 |
| TOTP 动态码 | 身份验证器显示的数字，默认 6 位 | 按用户绑定的密钥和参数校验 | 调用方加密保存密钥，保留绑定参数 |
| Passkey 浏览器验证请求 | 浏览器弹出的生物识别或设备确认 | 发起 WebAuthn 请求并检查浏览器返回值 | 调用方保存凭证和计数器 |
| Magic Link | 邮件中的一次性链接 | 生成链接、检查签名和有效期 | 使用后立即失效 |

这些信息都遵循同一套基本规则：

1. 先生成或发起。
2. 按需要保存一小段时间。
3. 到期自动失效。
4. 验证失败可以限制尝试次数。
5. 验证成功后通常只能使用一次。

模块职责也很直观：`issuer` 负责生成，`sender` 负责发送，`verifier` 负责检查。比如手机号登录就是“生成短信验证码 → 发送短信 → 用户输入验证码 → 检查验证码”。这些临时信息的具体保存位置由调用方通过 `Secrets` 提供，Bridge 不绑定 Redis 或数据库。

Magic Link 的签发和校验分别使用 `validator::issuer::Magic` 与 `validator::verifier::Magic`。Passkey 的浏览器流程发起和结果检查也分别由 issuer 与 verifier 负责。

## OIDC

OIDC 相关代码位于 `factor/oidc`：

- `flow.rs` 负责第三方登录授权码、回调地址、刷新 Token 等流程检查
- `state`、`nonce` 和 PKCE 用来防止伪造回调和重复提交
- `server.rs` 提供协议发现、撤销和响应数据结构
- `provider/` 构造第三方授权地址，读取 Discovery/JWKS，校验 ID Token，并把外部身份源返回的信息转换成统一的 `Identity`；授权地址中的 PKCE 只接受成对的 `code_challenge` 与 `S256`
- 用户、客户端和业务数据由调用方提供，Bridge 不创建业务用户

服务端 `Discovery` 只声明当前实现的 Authorization Code、PKCE、JWKS 和撤销能力，PKCE 只接受 `S256`。外部 Provider 使用 `factor::oidc::Config` 和 `factor::oidc::Provider`；调用方保存 state、nonce、PKCE verifier，并在回调时把验证后的 `Identity` 交给自己的账号绑定或登录流程。

## 运行示例

```bash
cargo run --example totp
cargo run --example pipeline_linear
cargo run --example pipeline_graph
cargo run --example pipeline_runner
cargo run --example pipeline_custom
cargo run --example provider_pipeline
cargo run --example sender_custom
```

- `totp` 演示自定义绑定参数、扫码后的首次确认和后续动态码校验
- `pipeline_linear`：手机号加滑块和短信验证码、密码加 TOTP
- `pipeline_graph`：风险分支、All 汇聚、Any 汇聚
- `pipeline_runner`：分别检查账号密码通过和拒绝的结果
- `pipeline_custom`：自定义密码校验和备用审计执行器
- `provider_pipeline` 在本机模拟 GitHub 授权码交换与资料读取
- `sender_custom`：用户自己的短信供应商适配器

基于内置能力的完整手机号验证码流程见 `tests/pipeline_services.rs`，覆盖滑块校验、验证码签发、短信发送、短信校验和审计写入。

## 验证

```bash
cargo check
cargo test
cargo bench --bench pipeline
cargo bench --bench security
```

当前测试覆盖基础认证信息、密码算法、Passkey 注册登录样例、存储接口和计数器并发更新、服务端 OIDC 授权码与 Token 刷新、外部 OIDC Discovery/JWKS/ID Token 校验、Provider 资料转换以及 SAML 签名、状态关联和防重复使用。


`Cards` 是公开的能力注册表，`Services` 是固定内置能力的默认 Runner。调用方可以实现自己的 `Runner`，使用 `Fallback` 单独替换或增加能力；每次登录只加载已发布的 Pipeline，不会动态改写进程内能力表。`Pipeline::execute_until` 接受调用方的 deadline 和取消信号，外层 future 的实际中断由调用方运行时负责。运行上下文、可恢复状态和 Provider JSON 响应都有大小边界，敏感材料可使用 `Sensitive<T>` 标记；风险、频控、锁定和重认证规则由调用方提供，bridge 只执行节点并传递结果。
