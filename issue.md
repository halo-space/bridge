# bridge 当前架构问题

这份文件只记录当前 bridge 代码和架构中还需要讨论的问题。

bridge 继续保持以下边界：

- 不管理业务用户、租户、组织、权限和 Session。
- 不绑定 Redis、PostgreSQL 或其他具体存储。
- 不负责 HTTP 路由和页面行为。
- 调用方负责保存和并发控制认证运行状态。

## 已确认边界

### Run 重复提交

同一个 Run 的请求去重、重复点击、请求重试和并发保存由调用方负责。

bridge 只负责校验 Run 的 Pipeline 版本、配置 Hash、节点状态和过期时间，不增加全局运行锁，也不限制不同用户或不同 Run 的正常并发登录。

### Effects 幂等键

`once(true)` 使用当前 Run 和节点作为作用域，只保证当前 Run 内只执行一次。

`idempotency` 由调用方指定完整作用域。调用方需要根据实际业务决定是否加入应用、用户、请求或其他业务标识。bridge 不自动修改调用方传入的幂等键。

### Effect 和 Run 的一致性

bridge 不保存失败的 Effect 中间结果。外部操作成功后，调用方可以根据业务需要记录完成结果和日志。

短信、邮件验证码等通知流程重试时创建新的 Run。新 Run 根据场景和目标地址读取仍在有效期内的验证码，存在时复用并跳过重复发送，没有时才重新签发和发送。

外部服务执行结果和调用方 Run 保存之间的事务一致性由调用方负责，bridge 不把不同存储和外部服务强行放进同一个事务。

### 验证码重试策略

`Code::issue` 每次调用都签发新的验证码。是否读取仍有效的验证码并复用，以及复用时是否跳过短信或邮件发送，由调用方根据场景、目标地址和存储策略决定。bridge 负责验证码格式、有效期和原子消费，不自动覆盖调用方的重试策略。

### OIDC Provider 地址信任

Provider 地址白名单、网络访问策略和生产环境 HTTPS 要求由调用方负责。bridge 负责 Discovery issuer、JWKS、签名、audience、过期时间、nonce 和协议字段校验，不限制企业内网 Provider。

### Token 密钥生命周期

密钥生成、私钥保存、活动密钥选择、轮换、旧密钥下线和 JWKS 发布由调用方或部署层负责。bridge 不保存密钥，不运行轮换任务，也不提供 HTTP 形式的 JWKS 服务。

bridge 只负责使用调用方传入的密钥签发和校验 Token，并遵守调用方配置的算法白名单和 issuer、audience、过期时间等校验规则。调用方需要在轮换期间保留旧公钥用于验签，并通过 `kid` 和 JWKS 对外标识当前可用的公钥。

### 能力字段约束

每个能力码拥有固定的输入字段、配置参数和输出字段。调用方可以替换能力的执行逻辑，但不能在 Pipeline 节点中临时增加未知字段。

页面配置和 `PipelineConfig` 都必须按照能力码的字段契约校验。敏感字段由能力契约明确标记，不再依赖字段名称猜测。

### 能力字段契约实现状态

已完成 `Cards` 的输入字段、参数、输出字段和敏感字段声明。Pipeline 编译会拒绝未注册字段、错误类型和不匹配的输入字段，Runner 返回结果也会按输出字段契约校验。敏感字段会进入 Run 的显式保护集合，证据、清理和持久化检查都会使用这份信息。

### 用户记录边界

`User` 只是调用方提供给内置认证因子的临时认证记录。bridge 不保存用户，也不维护本地账号映射。主体使用字符串 `subject`，业务数据库主键、UUID、ULID 或外部主体值都由调用方转换提供。

## 已确认设计结论

### 已确认：Passkey 认证状态大小和保存边界

`webauthn-rs` 的认证状态需要包含发起认证时的凭证信息。bridge 默认限制注册和认证 state 的序列化大小为 256 KiB，并在签发和校验两端检查。调用方负责把 state 放入自己的短期存储，并设置 TTL、压缩、加密和单次消费。bridge 不把 state 放入浏览器 Session，也不提供具体缓存实现。

调用方可以通过 issuer 和 verifier 的 `limit(bytes)` 设置更小的上限。超过上限会直接返回错误，不会截断或继续处理。

### 已确认：Limits 的频控和认证锁定语义

`Limits` 保持一个调用方可替换的策略契约，不拆成多个 Store。`allow` 只表示当前节点在窗口内是否可以执行，`count` 统计认证失败并返回锁定决策，`reset` 只清除认证成功后的连续失败状态。调用方可以使用不同 key 或不同存储区分发送频控与认证锁定，bridge 不定义租户、账号或业务命名空间。

## 外部依赖记录

Passkey 的 RSA 预发布依赖和 SAML 的 `chrono` 间接依赖来自上游库，不属于 bridge 自有代码问题。bridge 保持自己的 RSA 和 `jiff` 实现，不覆盖上游版本，也不为了消除间接依赖删除已有能力。

本轮 `cargo audit` 已确认 bridge 自有的 `sad-rsa` 已升级到 `0.10.6`。剩余 RSA 公告来自 `webauthn-rs` 使用的 `crypto-glue` 和预发布 `rsa`，`chrono` 来自 `saml-rs`，`pin-project-lite` 是间接依赖的 yanked 警告。它们需要等待上游升级，当前不修改 bridge 的协议实现或强行替换 Passkey、SAML 依赖。

## 已完成：RSA 多密钥按 `kid` 校验

`Token::with_rsa_keys` 接受活动私钥、活动 `kid` 和调用方提供的公钥集合。签发使用活动 `kid`，验签按 Token Header 中的 `kid` 选择公钥。缺少、未知、重复 `kid` 或活动密钥不在公钥集合中都会拒绝。

密钥生成、保存、轮换、旧密钥下线和 JWKS 发布仍由调用方或部署层负责。相关代码：`src/token/service.rs`、`src/token/jwks.rs`。

## 当前仍需讨论的架构选项

### Refresh Token Family

当前已经限制 Refresh Token 轮换链的绝对有效期，并保证同一个旧 Token 只能成功换发一次。是否需要在调用方存储中增加整个 Token Family 的重用检测、家族撤销和风险告警，取决于应用的会话策略。bridge 暂不维护会话家族和业务会话状态。

### 多键认证材料事务

验证码签发和通过凭证会涉及多个短期键。`Secrets` 当前提供单键原子操作，不提供跨键事务。bridge 会在中途写入失败时执行补偿清理，调用方如果需要严格事务语义，应在自己的 `Secrets` 实现中提供批量或事务操作，并在更高层封装对应能力。

## 本轮调用方视角审查

下面的问题按处理方式分开记录。可以在不改变职责边界的情况下直接修复的项目先处理，需要改变公共 API 或产品语义的项目保留讨论。

### 本轮已修复

1. `Token::issue_access` 只需要 Access Token，却通过双 Token 路径生成 Refresh Token。它会浪费签名计算，并让 Access Token 签发依赖 Refresh Token 配置。
2. 带自定义 Claims 的 Token 刷新后会丢失这些 Claims，初次签发和刷新后的 Access Token 载荷不一致。
3. SMTP 加密配置写错时会落入明文传输分支。未知值应直接返回配置错误，明文模式需要显式写出。
4. 短信发送日志会记录完整手机号。日志应使用脱敏目标，避免把手机号写入应用日志。
5. 短信和邮件发送配置的可用性检查不完整。页面或启动检查应尽早发现供应商、模板、签名、账号和加密配置缺失。
6. 应用 Token 现在必须显式指定并校验 `audience`。`verify_access`、`verify_refresh` 和 `verify_live` 都要求调用方传入期望的应用标识，OIDC Flow 使用 `client_id`。
7. `Services` 现在会把预期的认证拒绝转换成 `Output::Fail`，由 Pipeline 统一返回 `Progress::Retry` 或 `Progress::Deny`。存储、网络、配置和内部错误继续保留为 `Error`，基础因子的直接 `Result` API 不变。
8. `Node` 现在只保留 `input` 和 `output` 两份字段契约。页面 Pipeline 配置不再重复保存 `fields`，`Progress::Need.fields` 从当前节点的 `input` 自动生成。

### 仍需讨论

1. 默认 `Services` 是否允许注入 `Codecs`。密码模块支持自定义算法，但默认 Services 当前只能使用默认 Codecs，新增注入入口会影响 Services 的构造方式。
2. `Cards`、`Services`、`Runner` 是否合并为一个显式注册入口。当前页面能力、默认执行能力和自定义执行能力分开注册，发布前需要多次同步检查。
3. `Runner` 是否需要对象安全的动态注册方式。原生 async trait 不能直接作为 `Box<dyn Runner>`，多个自定义 Runner 只能嵌套 `Fallback`。
4. `timeout` 是否需要提供真正取消 Runner Future 的适配层。当前 timeout 只检查开始前和完成后，卡住的网络请求仍由调用方 runtime 负责取消。
5. 多路 route 是否要在 bridge 内真正并发执行。当前 fan-out 会同时激活多个逻辑分支，但 Runner 按队列串行执行。
6. OIDC 低层接口是否强制非空 `state`、`redirect_uri`、`client_id` 和必要的 `nonce`。当前这些参数部分交给调用方校验，低层自由度较高但安全护栏较弱。
7. 社交和企业 Provider 是否需要统一的协议接口。当前每个 Provider 都有独立方法，页面按配置动态选择时需要调用方自己编写分派 Runner。
8. `SocialProfile.raw` 是否默认保留完整第三方响应。它便于业务扩展，也增加了调用方误保存敏感字段的风险。
9. Refresh Token 是否需要 Family 级别的重用检测、撤销和风险告警。当前只限制绝对生命周期并消费单个旧 Token。
10. `Secrets` 的 `take_if`、`claim`、`incr` 是否需要补充更严格的原子性和过期语义文档，避免不同存储实现产生不同并发结果。

### 当前不纳入 bridge

租户隔离、业务用户绑定、本地账号映射、Session、RBAC、组织、数据库、HTTP 路由、重复请求去重和业务层的验证码复用仍由调用方负责。它们不作为 bridge 缺陷处理。

