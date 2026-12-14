# bridge 后续完成计划

这份计划记录 bridge 的能力和架构收口项。每项完成后必须同时更新代码、测试、USAGE 和 README，再勾选对应项目。

## 0.7.0 接入体验复查

- [x] 连续无输出检查只向同一条路径转交尚未验证的输入，支持清理后恢复和密码重试。
- [x] 检查、签发和执行节点按已声明的字段取值并校验，在申请外部租约前拒绝不完整的输入。
- [x] 区分 TOTP 直接登录与已确认身份的入口预检，保留调用方提供身份的方式。
- [x] 释放已完成节点的输入快照，保存和恢复执行相同的大小检查。
- [x] 保留超时后明确成功的发送结果，账号查询成功后才消费验证码，默认按单次登录去重。
- [x] 区分不同认证方式的计数键，统一 Passkey、设备与 TOTP 的身份来源。
- [x] 检查原生异步接口的 Send 约束，分开配置验证码、通过凭证和设备随机数的有效期。
- [x] 复用单次授权码交换的客户端配置，刷新时只保留仍获授权的范围。

本轮通过默认配置 232 项测试、最小配置 115 项测试和 2 项文档测试。独立接入项目验证了多线程执行、手册示例、连续 80 个检查节点后的状态恢复，以及账号查询临时失败后使用原验证码重试。

## 0.6.0 发布检查

- [x] 已确认身份的限流键同时区分身份来源与主体。回归测试覆盖两个来源返回同一编号、同一来源重复请求，以及输入相同账号直接登录。
- [x] 更新安装示例、旧版接口迁移说明和限流存储升级注意事项。

## 第三方登录和网络资源复用

- [x] GitHub、Google、微信、飞书、企业微信、钉钉和外部 OIDC 使用 `exchange()` 直接返回 `Identity`。需要详细资料时调用 `profile()`，用 `profile.identity()` 取身份。
- [x] 仅在开启 `with_raw()` 时保留用户资料或已验签的 OIDC 声明，并清理常见凭证字段。账号绑定和资料保存由应用决定。
- [x] 身份源实例按需创建并复用 HTTP 客户端，也可注入共享客户端。测试通过连接数、请求路径、请求头和超时行为验证复用。
- [x] OIDC 授权和换码可共用含公钥的 Discovery。遇到未知密钥编号只重读一次公钥，保持原授权码只使用一次。补测令牌缺少签发方、受众、主体或时间字段时的拒绝行为。
- [x] 更新接入手册和 GitHub 示例。缓存位置、有效期、地址信任、密钥和业务用户关系由应用管理。

本次新增 15 项回归测试。默认功能通过 215 项，最小功能通过 102 项，文档测试通过 2 项。手册第 7.2 至 7.5 节的 6 段 Rust 示例在独立调用项目中编译通过。网络用例使用本机模拟服务，未连接真实第三方账号。

## 应用 Token 的身份来源

- [x] 调用方选定 `Identity.subject`。签发器通过 `with_provider()` 选择保留登录来源，Access、Refresh 和 ID Token 共用同一套规则。验签结果通过 `Claims.provider` 读取来源。
- [x] 授权码换发和连续刷新保留应用主体。刷新只继承已验签的来源，旧令牌缺少来源时继续省略。自定义声明不能写入 `provider`。
- [x] 补充两个身份源返回相同用户编号、一个账号通过不同来源登录、切换签发配置、RSA 密钥轮换和同名旧声明的回归测试。
- [x] 更新迁移说明和使用手册。可运行示例通过本机模拟的 GitHub 接口获取身份，再用应用选定的主体签发并验证令牌。

本次新增 10 项回归测试。默认功能通过 200 项，关闭默认功能后通过 102 项，文档测试通过 2 项。独立调用项目在关闭默认功能的情况下运行了手册第 10.1 节的两段示例。

## Services 按需接入

- [x] 空参数创建 `Services`，按需注入存储、发送通道和算法。密码登录只需要 `Users`，账号、手机和邮箱密码节点共用 `Codecs`。
- [x] 基础执行器支持关闭默认功能。短信、邮件、Passkey 和设备分别编译，签发和校验一次性验证码可以独立使用。
- [x] 让 `Cards::run` 一次报告多个节点缺少的依赖。在执行时重新核对实际身份和输入。带有频控规则的内置节点拒绝缺失的 `Limits` 和 `Noop`。
- [x] 更新接入手册、迁移说明和最小密码登录示例，增加单通道测试和持续集成检查。

本次新增 12 项回归。完整功能通过 190 项，最小功能通过 95 项，文档测试通过 2 项。短信和邮件通过本地适配器测试，未请求外部供应商。

## 验证顺序和 TOTP 参数

- [x] 认证结果只报告身份、认证方式和时间。短信和邮箱验证码分别返回 `Method::Sms`、`Method::Email`。流程顺序由 Pipeline 决定。
- [x] `TotpBinding.config` 记录算法、位数和周期。绑定链接、动态码生成和登录校验共用相同参数。密钥和绑定仍由调用方保存。
- [x] `Services::totp` 接收服务端校验器，时间容差独立于限流窗口。账号直接登录和已确认身份后的验证使用同一份策略。
- [x] 更新迁移说明和可运行示例，覆盖独立 TOTP 登录、密码后恢复验证、先 TOTP 后短信、三种算法的标准向量和错误参数。

本次新增 12 项回归测试。默认功能通过 178 项，关闭默认功能后通过 86 项，文档测试通过 2 项。Rust 1.91 编译、Clippy、六个独立功能、七个示例和两组基准均通过。独立调用项目使用手册第 5.3 节的四段代码验证了两种登录顺序，动态码由测试程序模拟生成。

## 限流、认证方式锁定和账号锁定

- [x] `Limits::allow` 和 `count` 返回 `Decision`。`Limited` 和 `Locked` 可带剩余等待秒数，`reset` 只清理成功方式对应的失败记录。
- [x] `Services` 输出结构化原因。认证方式锁定结束当前分支，`Any` 允许改用其他方式，必经步骤失败则拒绝。账号状态由调用方检查，明确返回 `Output::Deny` 后结束整个流程。
- [x] 等待限流不扣节点访问和重试次数，流程总步数仍有效。签发和发送前先检查限制，发送等待时释放副作用租约。存储故障不增加失败计数。
- [x] 已更新接入手册、自定义 Runner 示例和回归测试，覆盖已有锁定、本次失败触发锁定、账号拒绝、计数隔离、验证码单次消费、等待后恢复及结构化结果序列化。

本次新增 10 项回归测试。默认功能通过 166 项，关闭默认功能后通过 80 项，文档测试通过 2 项。Rust 1.91、六个独立功能、六个示例、Clippy 和两组基准均已验证。独立调用项目编译了手册的四段限流示例，并运行了 8 项接入测试。短信使用测试发送器。

## 调用方接入回归

- [x] 风险阻断和普通分支失败分开处理，失败审计与最终拒绝保持一致。
- [x] 必经分支失败保留原始原因，停止队列，同时保留 Any 的备用路径。
- [x] 通知区分真实提交、显式模拟和跳过，严格模式预检关闭的通道。
- [x] 密码通过后使用已确认的身份读取 TOTP 绑定。
- [x] 验证码重试保留目标地址，清除旧验证码，恢复后重新请求缺少的字段。
- [x] 空检查保留输入，All 合并不同字段并拒绝同名冲突。
- [x] 内置执行器预检输入与输出，输入节点仅支持默认边。
- [x] Passkey 的临时状态使用专用大小上限，保存 Run 前仍需移除。
- [x] 统一短信、邮件的登录验证码场景，保留业务自定义场景。

本轮新增 19 项回归测试。默认功能通过 156 项，关闭默认功能后通过 78 项。另有 2 个文档测试和 6 个可运行示例。Rust 1.91 的编译及 Clippy、六个独立功能的编译、两组基准均通过。独立调用项目使用本地依赖、内存存储和测试发送器复核，未向真实用户发短信或邮件。

待讨论的架构选项见 [issue.md](issue.md)。以下为以前版本的验收记录。

## 当前修复计划

范围限于 Bridge。调用方负责存储、请求去重、业务身份、租户、Session 和权限。
保留 `Card.fields` 与 `Code::code()`，`Node.input` 是节点唯一的输入契约。

- [x] 1. 修复图执行。覆盖不同长度的 All 和 Any、条件路由、循环、输入继承、恢复和执行前的版本检查。
- [x] 2. 修复认证状态。覆盖可信时间、敏感字段、锁定计数、重试和取消，检查内置能力与组合 Runner。
- [x] 3. 拆分图、路由、契约、执行和副作用处理，复用索引和校验结果。保持 Pipeline 作为唯一编排入口。
- [x] 4. 按模块简化公共名称，统一导出，不添加旧名别名。
- [x] 5. 同步页面 Schema、手册和示例，运行默认及最小功能测试、Clippy、文档检查、独立示例和基准。

### 本地验收

- 默认功能 137 项测试通过，关闭默认功能后 70 项通过，仅启用短信时 53 项单元测试通过。另有 2 个 Rust 文档示例和 6 个独立示例运行通过。
- 分别检查 `sms`、`mail`、`social`、`enterprise`、`oidc` 和 `passkey` 的独立构建。修复单独启用短信时 HTTP 模块缺失的问题，补充请求错误隐藏 URL 和分块响应超限的回归测试。
- 直接提取使用手册中的能力注册、密码 Runner、三节点 JSON 和 Magic Link 片段编译验证。GitHub 示例通过本机模拟接口完成授权码交换和资料读取。
- Rust 1.100.0 下通过格式、工作区检查、最小功能、`social,enterprise`、全功能、Clippy、Rustdoc 和差异检查。Rust 1.91.0 下通过格式检查、全功能和最小功能编译及 Clippy 检查。
- `pipeline` 和 `security` 两组基准通过。相同机器的 10,000 轮 Pipeline 本地测试中，修改前平均每轮 13.269 µs，修改后 8.287 µs。这是模拟 Runner 的单次采样，不包含外部服务耗时。

## 本次收口记录

### C. 深度审计收口

- [x] Pipeline 在保存 Effect 完成记录前校验路由、身份、步数和输出大小，非法结果不会留下已完成的 Effect。
- [x] OIDC 授权码先完成客户端和协议校验，TokenResponse 组装成功后才原子消费授权码。
- [x] 外部 OIDC ID Token 强制校验 `iat`，并拒绝未来超过 60 秒的签发时间。
- [x] Refresh Token 轮换携带固定的原始签发时间，轮换不会无限延长绝对有效期。
- [x] 风险分数和时间差计算使用饱和或安全差值运算，避免极端输入溢出。
- [x] Google 支持独立配置授权地址，企业微信查询参数统一使用 URL 编码。
- [x] 腾讯云短信的远程 Endpoint 必须使用 HTTPS，本地开发地址允许使用 HTTP。
- [x] 验证码签发失败时清理已写入的部分状态，验证码通过凭证在写入失败时不提前消费通过状态。
- [x] TOTP 拒绝空 Secret，可恢复 Pipeline Run 增加输入字节数和集合规模限制。

以下两项已完成，并同步更新代码、测试、README、USAGE 和 issue.md。

### A. Refresh Token 单次轮换

- [x] 删除 `Token::renew`，收紧 `Token::renew_claims` 为 bridge 内部实现，不保留兼容别名。
- [x] 保留 `Flow::refresh_token` 作为唯一的 Refresh Token 换发入口。
- [x] 在换发入口完成客户端、签名、受众、过期时间和授权范围校验。
- [x] 先完成新 Access Token、Refresh Token 和可选 ID Token 的签发与响应组装，再通过 `Secrets::claim` 原子占用旧 Refresh Token。
- [x] 旧 Token 被占用后只允许一次成功换发。轮换不依赖额外的撤销写入，显式撤销继续使用独立的撤销入口。
- [x] 任意签名或响应组装失败都发生在占用旧 Token 之前，避免旧 Token 已消费但没有新 Token 返回。
- [x] 增加并发换发测试，确认同一个旧 Token 只有一个请求成功。

### B. PKCE 只接受 S256

- [x] `Pkce::check` 要求显式传入 `S256`，缺失方法和 `plain` 直接拒绝。
- [x] 公共客户端的授权请求必须同时提供 `code_challenge` 和 `code_challenge_method=S256`。
- [x] 机密客户端可以不使用 PKCE。只要提供 PKCE 参数，也必须使用 `S256`。
- [x] OIDC Discovery 只发布 `S256`。
- [x] 更新 Provider、授权码交换、示例和测试，删除 `plain` 的成功路径。
- [x] 在 USAGE 中说明客户端必须保存原始 verifier，并在换 Token 时提交同一个 verifier。

### 收口顺序

1. Refresh Token 单次轮换。
2. PKCE S256 约束。

### 总体验收

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo check --no-default-features
cargo test --workspace --all-targets
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo audit
git diff --check
```

## 范围

bridge 负责认证协议、认证材料、Token、Pipeline 和可复用扩展契约。

调用方负责 HTTP 路由、Session、业务用户、账号绑定、租户、组织、权限、数据库、缓存、UserInfo 端点和 Introspection 端点。

bridge 不新增 RBAC、业务用户中心、Session 管理和租户字段。

## P0：先完成核心闭环

### 1. OIDC 服务端核心闭环

- [x] 授权码兑换可以完成统一的 TokenResponse。
- [x] 根据 scope 生成 access token、refresh token 和 ID token。
- [x] 校验 client、redirect_uri、PKCE、nonce、client authentication、scope 和 grant type。
- [x] 明确 Token 的过期时间、token_type、scope 和 ID token claims。
- [x] Refresh Token 轮换失败时不能产生半完成状态。
- [x] 增加授权码兑换、TokenResponse、ID token 和 refresh rotation 的完整测试。

完成标准：调用方只提供身份主体和 Token 配置，bridge 可以返回标准 OAuth/OIDC TokenResponse；bridge 不创建用户、不保存 Session。

### 2. 统一身份主体模型

- [x] 定义不依赖本地数据库 ID 的主体模型。
- [x] OIDC 授权码、Refresh Token、Passkey、TOTP、Provider 和审计统一使用主体或 Identity。
- [x] 移除协议核心对 User 和 i64 user_id 的强制依赖。
- [x] 为现有账号密码能力保留调用方适配入口，不把本地账号模型变成 bridge 的中心模型。
- [x] 增加不同 Provider、不同主体格式和身份不一致的测试。

完成标准：bridge 可以处理字符串主体、外部 Provider 主体和调用方自定义主体，不要求业务用户表使用整数 ID。

### 3. 外部 OIDC Provider 完整流程

- [x] 增加授权地址构造。
- [x] 增加 authorization code 兑换。
- [x] 增加 Discovery 和 JWKS 读取契约。
- [x] 校验 ID token 签名、issuer、audience、过期时间、nonce 和 PKCE。
- [x] 将验证后的 claims 转换为统一 Profile 和 Identity。
- [x] 外部 OIDC Provider 失败、过期、错误 issuer、错误 audience 和错误 nonce 必须有测试。

完成标准：外部 OIDC 登录可以从授权地址、回调 code 一直到标准 Identity，调用方再决定是否绑定业务用户。

## P1：生产安全和扩展边界

### 4. 短期凭证原子生命周期

- [x] 扩展 Secrets，提供统一的原子占用或消费能力。
- [x] Refresh Token 轮换使用原子占用并保证签发失败不消耗旧 Token。
- [x] OIDC state、nonce、Passkey state 和 Device nonce 支持过期、单次消费和并发安全。
- [x] 授权码和 Device nonce 的存储键改为摘要或随机句柄，不直接使用凭证值。
- [x] 增加并发重复消费测试。

### 5. 频控和锁定接入 Pipeline

- [x] Services 支持调用方注入 Limits。
- [x] 短信、邮件、验证码、密码和 TOTP 节点可以使用频控。
- [x] 接入锁定规则的读取、失败递增、成功清零和锁定时间。
- [x] 风险引擎可以作为 Pipeline 的可选检查节点使用。
- [x] 频控和锁定仍由调用方提供存储，bridge 不添加租户字段。

### 6. Pipeline 执行边界

- [x] timeout 支持调用方明确传入执行租约或取消边界。
- [x] Effects 的占用契约包含租约有效期、完成、取消和接管规则。
- [x] 明确 fan-out 是顺序执行还是由调用方并发执行，并在 API 和文档中统一说明。
- [x] 明确 Pipeline 是严格 DAG，还是允许带上限的回边图；代码、命名和测试保持一致。
- [x] Runner 错误区分临时错误和业务拒绝，不能把所有 OAuth、短信和邮件错误都自动重试。
- [x] 运行状态支持可信存储边界、TTL 和配置版本校验；不允许不可信客户端直接修改 Run。

### 7. 密码和 TOTP 安全能力

- [x] PBKDF2、SM3 和 TOTP 校验统一使用常量时间比较。
- [x] SM3 改为适合密码存储的 KDF 形式，或明确限制为兼容算法并给出安全边界。
- [x] PBKDF2 参数增加上限，避免恶意参数造成 CPU 消耗。
- [x] TOTP 支持调用方配置算法、位数、周期和允许偏移。
- [x] TOTP Secret 增加绑定、启用、停用和替换时的调用方存储契约说明。

### Pipeline 输入契约

- [x] 删除 `Node` 和 `NodeConfig` 的重复 `fields` 字段。
- [x] 由 `Node.input` 作为唯一输入契约，`Node.output` 继续描述 Runner 输出。
- [x] `Progress::Need.fields` 从当前节点的 `input` 自动生成，覆盖 Input 和 Verify 节点。
- [x] Bridge 导出的 Schema、示例、测试和使用手册不再生成或保存节点 `fields`。

### 8. Passkey 状态和存储闭环

- [x] 注册和认证状态明确由调用方以短期单次凭证保存和消费。
- [x] 状态过期、重复使用、错误主体和错误凭证必须拒绝。
- [x] 注册和认证 state 有默认序列化大小上限，并允许调用方设置更小的上限。
- [x] 计数器 CAS、凭证主体和认证结果更新保持一个明确的原子边界。
- [x] 未知 Credential ID 不能被当作认证成功。
- [x] 增加并发认证、重复状态和跨主体认证测试。

### 9. 通知和 Provider 扩展

- [x] 邮件发送增加与短信一致的可替换 Sender 契约。
- [x] Notify 支持调用方注入自定义邮件和短信通道。
- [x] GitHub、Google、微信、飞书、企业微信和钉钉统一输出 Profile 或 Identity。
- [x] Provider 统一错误分类、超时、重试和响应字段校验。
- [x] Provider 仍由调用方 Runner 接入 Pipeline，不自动绑定本地用户。

## P2：结构、性能和维护质量

### 10. Services 和能力注册

- [x] Services 的内置能力表继续保持显式注册，移除重复兼容别名。
- [x] 自定义能力使用公开注册接口，不修改 bridge 内部字符串分派。
- [x] issuer、sender、verifier 可以独立替换，不要求调用方替换整个 Services。
- [x] 每个能力码、参数、版本和 Runner 支持情况保持一致。

### 11. 运行状态和数据保护

- [x] 为 Context、Evidence、Run 和 Provider 原始资料增加大小边界。
- [x] 敏感数据由显式类型或字段标记控制，不只依赖字段名猜测。
- [x] 审计 metadata 在写入前完成敏感字段清理。
- [x] 运行状态序列化、恢复、过期和清理流程补齐测试。

### 12. 审计和规则模型

- [x] 内置审计节点覆盖支持的审计事件，未支持事件显式返回错误。
- [x] 审计模型不强制依赖本地 user_id，可直接记录 Identity 或主体。
- [x] 风险、锁定、重认证规则和 Pipeline 节点的输入输出格式统一。

### 13. Feature 和依赖拆分

- [x] OIDC 核心、外部 OIDC Provider、社交 Provider、企业 Provider 和 Passkey 的 feature 边界独立。
- [x] 不使用某个 Provider 时不引入对应 HTTP 或协议依赖。
- [x] 完成默认 feature、无 feature、social、enterprise、passkey 的编译矩阵。

### 14. 测试和发布质量

- [x] 增加 OIDC、Refresh Token、Passkey、验证码和 Effects 的并发测试。
- [x] 增加 Pipeline 配置、Provider 响应、Token claims 和存储状态的属性测试或模糊测试。
- [x] 增加真实协议样例和可控 Mock 服务测试。
- [x] 增加密码、TOTP、Token、Pipeline、Provider 和 Sender 的 benchmark。
- [x] 增加 CI、MSRV、clippy、rustdoc、依赖安全检查和 feature 矩阵。
- [x] SAML 已迁移到 `saml-rs` 0.8 的 AWS-LC 后端；bridge 自有 RSA 已迁移到 `sad-rsa`，测试不再直接依赖旧 RSA 包。
- [x] 已升级 `sad-rsa` 到 `0.10.6`，并保持 `lettre` 和 `url` 使用修复公告后的版本。
- [x] 升级 `webauthn-rs` 到 0.6.3，`crypto-glue` 0.2.3 已使用稳定版 `rsa` 0.10.0。
- [x] 更新邮件、JSON 和签名相关依赖。0.5.0 锁文件通过 `cargo audit`，未报告漏洞或已撤回版本。SAML 间接依赖的 `chrono` 仍有停止维护提示。
- [x] SAML 元数据的信任策略改为调用方显式选择；生产入口使用固定证书签名，未签名模式只能作为明确的兼容选项。
- [x] SAML `Tracker` 增加发起时间和过期边界，恢复时由 bridge 校验有效期；调用方 TTL 仍用于清理存储。
- [x] bridge 自有时间逻辑已迁移到 `jiff`。SAML 的 `chrono` 仅是上游间接依赖，不属于 bridge 自有代码。

## 每项完成时的验收

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo check --no-default-features
cargo check --no-default-features --features "social,enterprise"
cargo test --workspace --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --no-default-features --lib -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
git diff --check
```

代码、测试、README、USAGE 和本计划必须一起更新，未通过验收的项目不能勾选完成。
