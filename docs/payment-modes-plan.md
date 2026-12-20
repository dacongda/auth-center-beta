# 支付中心两种支付模式架构与安全规划

> **文档状态**：修订版架构与安全设计方案（基于当前代码库 `payment-v3` 实现与 `docs/payment-security-plan.md`、`docs/payment-module.md`）。本文用于指导后续实施，**不代表订单、商品、临时 token、票据、应用 webhook、轮询或退款已经实现**。

---

## 0. 对现有草稿的审查与关键修订摘要

现有草稿已确立了正确的核心原则（服务端状态为唯一权威、双模式共用订单内核、临时 token 与票据分离、高熵哈希存储、webhook 至少一次与轮询兜底、分阶段实施）。但对照当前仓库真实代码与 `docs/payment-security-plan.md` 的硬约束，发现以下 **10 处关键缺口与代码级冲突**，本版已逐一修订：

| 编号 | 原草稿缺口 / 与代码现状的冲突 | 真实代码依据 | 本版修订方案 |
| --- | --- | --- | --- |
| 1 | 仅原则性提到“建议独立应用 secret”，未明确禁用现有 `ClientSecret` 与认证 Cookie，也未给出签名与防重放规范 | `Handler/BasicAuthorizationHandler.cs` 直接按明文 SQL 匹配 `ClientId && ClientSecret`、非常量时间比较、错误时返回 HTTP 400 OAuth 格式；`Program.cs` 默认挂浏览器 Session/Cookie | **强制独立应用支付 API 凭据**（`PaymentAppKey` + `PaymentApiSecret`，支持双密钥轮换）+ **强制 HMAC-SHA256 请求签名与时间戳/Nonce 防重放**；支付应用 API 严格绕过浏览器 Session/Cookie 中间件，禁止复用 `ClientSecret` 或管理态 |
| 2 | 未发现现有 `PaymentBinding` 删除策略会破坏在途订单的迟到回调 | `Data/AuthCenterDbContext.cs` 中 `PaymentBinding.ApplicationId` 配置了 `OnDelete(DeleteBehavior.Cascade)`；`Controllers/ApplicationController.cs` 解绑时直接 `RemoveRange` 硬删除 | 实盘前将 `PaymentBinding` 外键改为 `Restrict`，解绑改为**软停用**（禁止新下单，保留 `CallbackId` 接收迟到签名回调），仅在确认无在途订单与争议窗口期后归档 |
| 3 | 未覆盖核心 HTTP 管线对支付 API 的隐性干扰 | `Program.cs` 中 `InvalidModelStateResponseFactory` 把参数错误包装成 **HTTP 200** `JSONResult`；`MapFallbackToFile("index.html")` 会吞掉未匹配的 API 路径；仅 `/api/modules/payment/notify` 绕过了 Session | 新增支付业务 API 显式配置独立路由与管线：绕过浏览器 Session/Cookie、返回真实 HTTP 4xx/5xx（RFC 7807 / 统一错误码 JSON）、未匹配或关闭时返回真实 `404`/`503` 而非 SPA HTML |
| 4 | 未指出现有 `Modules/Payment` 缺少出站下单/查单凭据且 `Notice` 缺少订单与金额字段 | `Modules/Payment/Provider.cs` 仅校验验签字段（Stripe 缺 API SecretKey、支付宝缺应用私钥与网关环境、微信缺商户私钥与证书序列号）；`Notice` 仅含 `EventId/EventType/TransactionId/Merchant` | 演进内部契约至 `payment-v4` 与 `ProviderSettings.v2`（兼容旧 `v1` 仅验签实例），扩展 `VerifiedChannelEvent` 携带商户订单号、金额最小单位、币种、渠道状态与环境标识 |
| 5 | 订单状态机把 `REFUNDED` 放在收款主链末端，且未定义迟到付款、重复实收与并发尝试 | `docs/payment-security-plan.md` 第 5 节明确要求“支付成功、退款、撤销、争议分别记录，不用一条线性状态链覆盖历史事实” | 拆分 **`PaymentOrder`（收款生命周期）**、**`PaymentAttempt`（单次渠道发起）** 与 **`PaymentTransaction`（不可变资金账本）**，并引入正交的 `RefundStatus` 与 `AnomalyFlags`（迟到付款、超额/重复实收、金额不符） |
| 6 | 返回地址白名单未与现有 OAuth `RedirectUrls` 隔离 | `Utils/RedirectUriPolicy.cs` 允许 OAuth `RedirectUrls` 使用站点根路径通配符 `/*` 及普通 HTTP | 为应用建立独立的 **`PaymentReturnUrls` 精确白名单**（生产强制 HTTPS、严格禁止 `/*` 通配符、禁止协议相对 URL 与任意路径拼接），不得复用 OAuth `RedirectUrls` |
| 7 | 临时 token 直接留在浏览器 URL 中存在 Referer、历史与日志泄露风险；未明确 CSRF 防护 | 原草稿仅说明 `Referrer-Policy: no-referrer` 与短 TTL | 采用 **PRG 单次兑换模式**：入口 `checkoutToken` 仅用于服务端单次兑换，立即签发绑定订单的 `HttpOnly; Secure; SameSite=Lax; Path=/pay` 受限会话 Cookie 并 `303` 重定向去除 URL 中的 token；提交确认校验双提交 CSRF + `Origin`/`Sec-Fetch-Site` |
| 8 | 未覆盖模式二 A“渠道回跳先于异步回调到达”的竞态，也未细化模式二 B 推送等待策略 | 实际支付渠道（Stripe/支付宝/微信/PayPal）浏览器回跳普遍早于异步通知；PayPal 回跳仅代表买家批准，尚需服务端 Capture | 模式二 A 回跳入口执行受锁保护的有限次服务端查单（PayPal 执行服务端 Capture）后，无论当前处于 `PROCESSING` 还是 `PAID` 均签发只读票据跳回应用，由应用轮询收敛；模式二 B 设定有界等待（默认 15s），超时显示已付款并提供安全返回与票据兜底 |
| 9 | Webhook SSRF 防护仅停留在“禁重定向与 HTTPS”，缺少 DNS Rebinding 防护 | 域名在校验时解析为公网 IP、发包时解析为内网/元数据 IP（`169.254.169.254` / `127.0.0.1`）可绕过简单 URL 校验 | 在出站 `SocketsHttpHandler.ConnectCallback` 中执行**连接前 IP 校验并直连已校验 IP**，阻断私网/回环/链路本地/元数据/CGNAT 地址，叠加独立出站网络与熔断 |
| 10 | 前端用户页路由与现有管理路由守卫冲突；未细化零小数/三位小数币种处理 | `web/src/router/guard.ts` 将所有 `isPaymentPath(to.path)` 硬编码限制为 `platform-admin` | 严格分离路由命名空间：管理端保留 `/payment/*`（`platform-admin` + `paymentReady`），用户侧使用独立前缀 `/pay/*`（无管理侧边栏、不继承管理会话权限）；补充 ISO 4217 精度表（0/2/3 位小数）与非浮点 `decimal` 渠道换算规则 |

---

## 1. 当前架构总结与必须保持的边界

### 1.1 现状盘点（基于现有代码）

- **功能开关与平台权限**（`Controllers/SystemFeaturesController.cs`）：
  - 开关以 `FeatureChange` 仅追加表记录（`Key = "payment"`，版本递增，附带操作人、原因、TOTP 时间步唯一约束防重放）。
  - 仅直属顶级 `built-in` 群组的管理员（`ManagementScope.PlatformPolicy`）且完成初始密码修改与 TOTP 启用后可切换。
  - 开关控制管理与业务访问，**不直接启停容器**（核心无 Docker 权限）。
- **提供商实例与应用绑定**（`Models/Provider.cs`、`Models/PaymentBinding.cs`、`Controllers/PaymentController.cs`、`Controllers/ApplicationController.cs`）：
  - 复用 `Provider` 表（`Type = "Payment"`，`SubType` 为 `Stripe` / `PayPal` / `Alipay` / `WeChatPay`），支持同渠道多实例。
  - 实例配置密文 `PaymentSettings`、实例标识 `PaymentInstance` 和公开商户标识 `PaymentMerchant` 保存在 `Provider` 上，并带有 JSON/XML 忽略标记。
  - `ApplicationController.Save` 在 `Serializable` 事务中将支付绑定写入独立表 `PaymentBindings`（一个提供商实例绑定一个应用，生成随机 `CallbackId`），并主动从 `Application.ProviderItems` 中移除 `Type == "Payment"`，避免泄露到公开登录投影。
- **独立支付服务与回调验签**（`Services/PaymentModule.cs`、`Modules/Payment/`、`docker-compose.payment.yaml`）：
  - 独立 .NET 10 进程运行在 `payment-internal`（内部网络）+ `payment-egress`（外网出口）双网络中，不暴露公网端口。
  - 按 `payment-v3` 契约提供 `/health`、`/providers`、`/configure/{channel}/{instance}`、`/verify/{channel}/{instance}`。
  - 使用独立 ASP.NET Core Data Protection 密钥环（持久化在独占卷 `payment-keys:/app/keys`），按 `(channel, instance)` 密封/解封配置。
  - 核心在 `/api/modules/payment/notify/{channel}/{callbackId}`（已绕过 Session/Auth 中间件、启用并发限流 `payment-notify` 和 256 KiB 请求体上限）接收渠道通知，转发白名单签名头与原始字节给独立服务验签，验签通过后按 `(Channel, Merchant, EventId)` 唯一索引落库 `PaymentEvents`，落库成功后应答渠道（支付宝返回 `success`，其余返回 `204`）。
- **前端支付中心**（`web/src/views/system/module-page.vue`、`web/src/router/guard.ts`）：
  - 仅在 `platform-admin` 且 `paymentReady` 时动态挂载 `/payment` 路由；页面每 25 秒及恢复可见时复核开关版本，版本变更或关闭时立即清空状态并退出。

### 1.2 必须保持的架构与安全边界

1. **认证主库与资金密钥物理隔离**：独立支付服务（`Modules/Payment`）不得持有身份库连接、用户登录会话、SSO 签名私钥或管理后台 Token；核心认证服务（`AuthCenter`）不得持有 Data Protection 密钥环、渠道 API 私钥或直接访问渠道网关。
2. **登录投影与收款授权零耦合**：支付提供商、商品、订单、支付秘钥绝不进入 `/api/user/info`、OAuth/OIDC/SAML/CAS 登录上下文、通用 `ProviderController` 或 `Application.ProviderItems` JSON。
3. **默认不安装、不启用、零常驻开销**：未配置 `Modules:Payment:Endpoint` 时核心零支付请求、零后台任务、零支付库连接；普通登录与 SSO 不查支付表、不查支付开关。
4. **实盘部署门控独立于控制台开关**：依据 `docs/payment-security-plan.md` 第 5 节，独立支付服务新增部署级只读配置 `Payment:LiveTradingEnabled`（默认 `false`，仅允许沙箱/测试商户交易；生产实盘需由部署方显式开启，控制台开关无法越权打开）。
5. **内部调用最小上下文**：核心不向支付服务转发浏览器 Cookie、管理 JWT 或应用明文 secret；核心仅转发经过鉴权后的最小结构化上下文（`appId`、`featureVersion`、`actorId`、操作类型与负载）。

### 1.3 上线前必须修复的现有代码约束

1. **`PaymentBinding` 禁止级联删除与硬解绑**：
   - 将 `PaymentBinding.ApplicationId` 外键 `DeleteBehavior.Cascade` 改为 `DeleteBehavior.Restrict`；存在支付绑定或历史订单的应用禁止硬删除。
   - 新增 `IsActive`、`DisabledAt` 字段；在管理端解除应用与提供商绑定时，若该实例已产生订单则执行**软停用**（阻止新下单，但 `/notify/{channel}/{callbackId}` 仍可识别该绑定并处理迟到签名回调）。
2. **核心 API 管线与错误格式隔离**：
   - 将 `/api/payment/`（应用服务端 API、用户收银台/商品/结果 API）与 `/api/modules/payment/notify/` 一并纳入 `UseWhen` 隔离规则，**应用 API 与渠道回调均不初始化浏览器 Session/Cookie 中间件**。
   - 为支付控制器使用独立 `ApiBehavior` / 过滤器，参数校验失败返回真实 `400`/`422` JSON，禁止沿用核心的 HTTP 200 `JSONResult.ResponseError` 惯例。
   - 为 `/api/*` 增加显式 API 兜底路由返回真实 `404` JSON，防止关闭或未安装的支付接口落入 `MapFallbackToFile("index.html")`。
3. **独立支付数据库上下文与受限 DB 账号**：
   - 新增订单、商品、票据、Outbox、账本表全部放入**独立的 `PaymentDbContext`（独立 PostgreSQL 数据库或独立 `payment` schema + 独立最小权限数据库角色 `authcenter_payment`）**，由 `Modules/Payment` 独占迁移与读写。
   - 核心的 `AuthCenterDbContext.Database.Migrate()` 绝不触及支付业务表；支付业务迁移在启动独立支付容器的部署步骤显式执行。
   - 核心仅保留轻量元数据/引用：`FeatureChanges`、`Provider`（`PaymentInstance/PaymentSettings/PaymentMerchant`）、`PaymentBindings` 以及新的 `ApplicationPaymentCredentials`（应用支付网关鉴权所需的哈希凭据，详见 3.2）。

---

## 2. 统一领域模型、状态机、幂等与可靠交付

两种支付模式（模式一：应用定义商品；模式二：支付中心定义商品）共享同一套订单、支付尝试、资金账本、事件与 Outbox 内核，仅在**订单来源（定价权威）**与**收银台创建/返回编排**上区分。

### 2.1 存储归属与核心实体设计

```mermaid
flowchart LR
    subgraph Core["AuthCenter 核心 (AuthCenterDbContext)"]
        App["Application"]
        Prov["Provider (Type=Payment, 密文)"]
        Bind["PaymentBinding (CallbackId, 软停用)"]
        Cred["AppPaymentCredential (API Key/Hash, 限额)"]
        Feat["FeatureChanges (开关与版本)"]
    end

    subgraph Pay["独立 Payment 服务 (PaymentDbContext / 独立库或 Schema)"]
        Cfg["AppPaymentPolicy (WebhookUrl/Secret密文, ReturnUrl白名单)"]
        Prod["PaymentProduct & AllowedProvider"]
        Ord["PaymentOrder (权威状态, 金额快照, RowVersion)"]
        Att["PaymentAttempt (渠道单号, 发起尝试)"]
        Led["PaymentTransaction (不可变资金账本)"]
        Evt["ChannelEvent (已验签渠道通知)"]
        Tok["CheckoutToken & CheckoutSession"]
        Tkt["PaymentTicket (只读查询票据)"]
        Out["WebhookOutbox & DeliveryAttempt"]
        Idem["IdempotencyRecord"]
    end

    Core -- "payment-v4 内网受签调用\n(最小上下文 + 密文)" --> Pay
```

#### 核心实体关键字段与约束

| 实体 | 归属 | 关键字段 | 唯一约束 / 索引与安全约束 |
| --- | --- | --- | --- |
| `AppPaymentCredential` | Core | `Id`, `ApplicationId`, `KeyId` (`pk_...`), `SecretProtected`（带认证信封密文，绑定 `appId` + `keyId` 用途，仅验签时解封，见 3.2）, `Status` (`ACTIVE`/`ROTATING`/`REVOKED`), `ExpiresAt`, `CreatedAt` | 唯一 `(KeyId)`；支持每应用最多 2 个有效密钥平滑轮换；查询永不回传明文或密文 |
| `AppPaymentPolicy` | Payment | `ApplicationId` (PK), `Enabled`, `AllowedModes` (`MODE1`/`MODE2`), `AllowedCurrencies[]`, `MinAmountMinor`, `MaxAmountMinor`, `DailyLimitMinor`, `ReturnUrls[]`（精确白名单）, `NotifyUrl`（HTTPS 精确地址）, `WebhookSecretProtected`（DataProtection 密封）, `WebhookKeyId`, `DefaultWaitWebhookSeconds` (默认 15) | 仅由平台管理员配置并审计；修改 `NotifyUrl`/`ReturnUrls` 时执行严格格式与主机校验 |
| `PaymentProduct` | Payment | `Id`, `PublicId` (`prod_...` 不可枚举), `OwnerApplicationId`, `Version` (递增), `Name`, `Description`, `AmountMinor` (>0), `Currency`, `Status` (`DRAFT`/`ACTIVE`/`ARCHIVED`), `AllowedProviderIds[]`, `DefaultReturnMode` (`APP_TICKET`/`CENTER_RESULT`), `DefaultNotifyMode` (`WEBHOOK`/`POLL`/`BOTH`), `DefaultReturnUrl`, `RequireLogin` (bool), `UpdatedAt` | 唯一 `(PublicId)`；`AllowedProviderIds` 必须全部属于 `OwnerApplicationId` 的激活 `PaymentBinding`；`DefaultReturnUrl` 必须在 `AppPaymentPolicy.ReturnUrls` 中 |
| `PaymentOrder` | Payment | `Id`, `OrderNo` (`ord_` + 128-bit 随机/ULID，非自增), `ApplicationId`, `Mode` (`APP_DEFINED`/`CENTER_PRODUCT`), `AppOrderNo`（模式一必填，模式二可选）, `ProductId?`, `ProductVersion?`, `Subject`, `Description`, `AmountMinor`, `Currency`, `Environment` (`SANDBOX`/`LIVE`), `ProviderId?`（模式一建单固定；模式二直达页在确认提交时固定）, `ProviderInstanceId?`, `MerchantId?`, `Status`, `RefundStatus` (`NONE`/`PARTIAL`/`FULL`), `AnomalyFlags`（位掩码：`LATE_PAID`/`DUPLICATE_CAPTURE`/`AMOUNT_MISMATCH`）, `ReturnMode`, `NotifyMode`, `ReturnUrlSnapshot`, `ClientState`（不透明原样回传）, `ExternalUserRef?`（应用传入的用户标识，仅审计）, `AuthUserId?`（若登录 AuthCenter）, `ExpiresAt`, `PaidAt?`, `ClosedAt?`, `RowVersion` (乐观锁), `FeatureVersion` | 唯一 `(ApplicationId, AppOrderNo)`（当 `AppOrderNo IS NOT NULL`）；唯一 `(OrderNo)`；金额/币种/商品快照/`ReturnUrlSnapshot`/`ReturnMode` 一旦进入 `AWAITING_PAYMENT` 不可变 |
| `PaymentAttempt` | Payment | `Id`, `AttemptPublicId`, `OrderId`, `ApplicationId`, `ProviderId`, `ProviderInstanceId`, `Channel`, `MerchantOrderNo`（发给渠道的全局唯一商户单号）, `ChannelIdempotencyKey`, `ChannelPaymentId?`（如 Stripe PI/Session ID、PayPal Order ID、微信 prepay_id）, `Status` (`INIT`/`PENDING`/`SUCCEEDED`/`FAILED`/`CLOSED`/`UNKNOWN`), `PayActionType` (`REDIRECT`/`QR_CODE`/`CLIENT_TOKEN`), `PayActionPayloadProtected?`, `ExpiresAt`, `CreatedAt` | 唯一 `(MerchantOrderNo)`；部分唯一索引 `WHERE Status IN ('INIT','PENDING','UNKNOWN')` 保证首期**每笔订单同时仅允许 1 个未决支付尝试** |
| `PaymentTransaction` | Payment | `Id`, `OrderId`, `AttemptId?`, `ApplicationId`, `Channel`, `Environment`, `MerchantId`, `ChannelTransactionId`（如 Stripe Charge/PI、PayPal Capture ID、支付宝 `trade_no`、微信 `transaction_id`）, `Type` (`PAYMENT`/`REFUND`/`DISPUTE`), `AmountMinor`, `Currency`, `ChannelStatus`, `OccurredAt`, `Source` (`WEBHOOK`/`QUERY`), `IsAnomaly` | **不可变追加表**；唯一 `(Channel, Environment, MerchantId, Type, ChannelTransactionId)`；轮换密钥不改变去重范围 |
| `ChannelEvent` | Payment | `Id`, `Channel`, `Environment`, `MerchantId`, `ProviderInstanceId`, `ApplicationId`, `EventId`, `EventType`, `MerchantOrderNo?`, `ChannelTransactionId?`, `AmountMinor?`, `Currency?`, `ProcessStatus` (`RECEIVED`/`PROCESSED`/`IGNORED`/`ANOMALY`), `ReceivedAt`, `ProcessedAt?` | 唯一 `(Channel, Environment, MerchantId, EventId)`；仅验签通过后写入，未验签请求绝不占位 |
| `CheckoutToken` | Payment | `Id`, `TokenHash` (SHA-256), `OrderId`, `ApplicationId`, `ExpiresAt`, `ConsumedAt?`, `RevokedAt?` | 唯一 `(TokenHash)`；同订单重发时撤销旧 token；兑换后标记 `ConsumedAt` |
| `CheckoutSession` | Payment | `Id`, `PublicId` (`cs_...`), `SessionSecretHash`（绑定浏览器 Cookie）, `CsrfTokenHash`, `OrderId`, `ApplicationId`, `ResultRef` (`res_...` 不可枚举), `ExpiresAt`, `CreatedAt` | 唯一 `(PublicId)`、唯一 `(ResultRef)`；隔离浏览器访问权限 |
| `PaymentTicket` | Payment | `Id`, `TicketHash`, `OrderId`, `ApplicationId`, `ExpiresAt`, `RevokedAt?`, `QueryCount`, `LastQueriedAt?` | 唯一 `(TicketHash)`；严格绑定 `(ApplicationId, OrderId)`，只读 |
| `WebhookOutbox` | Payment | `Id`, `EventId` (`evt_...`), `ApplicationId`, `OrderId`, `EventType`, `PayloadJson`, `Status` (`PENDING`/`DELIVERED`/`DEAD_LETTER`), `AttemptCount`, `NextAttemptAt`, `LastHttpStatus?`, `LastErrorCode?`, `DeliveredAt?`, `CreatedAt` | 唯一 `(EventId)`；索引 `(Status, NextAttemptAt)`；与订单状态变更同事务提交 |
| `IdempotencyRecord` | Payment | `Id`, `ApplicationId`, `Operation`, `IdempotencyKey`, `RequestHash` (SHA-256 规范请求体), `ResponseStatus`, `ResponseBodyJson`, `ExpiresAt`, `CreatedAt` | 唯一 `(ApplicationId, Operation, IdempotencyKey)`；同键不同 `RequestHash` 返回 `409 Conflict` |

### 2.2 金额、币种与最小货币单位规范

- **统一整数存储**：所有金额字段统一使用 `long`（PostgreSQL `bigint`）表示**币种最小单位正整数（`AmountMinor > 0`）**，严禁使用 `float` / `double` 进行计算或比较。
- **内置 ISO 4217 精度表（禁止隐式假设两位小数）**：
  - **0 位小数（exponent = 0）**：`JPY`、`KRW`、`VND`、`CLP`、`TWD`（注：部分渠道如 Stripe 对 `TWD` 仍按 2 位最小单位计费，必须按 **渠道 × 币种映射表** 校验，不得盲目套用单一换算）。
  - **2 位小数（exponent = 2）**：`CNY`、`USD`、`EUR`、`GBP`、`HKD`、`SGD`、`AUD`、`CAD` 等。
  - **3 位小数（exponent = 3）**：`KWD`、`BHD`、`OMR`（首期默认不开启，按需白名单放行）。
- **渠道金额格式转换规则**：
  - Stripe / 微信支付：直接传递整数最小单位（并核对渠道要求的最小/最大单笔金额，如 Stripe USD ≥ 50 cents）。
  - 支付宝 / PayPal：在适配器层使用 `decimal` 精确缩放（`AmountMinor / 10^exponent`）并按固定 `CultureInfo.InvariantCulture` 格式化为定长小数字符串（如 `100` CNY → `"1.00"`）；回调/查单反解析时严格检查小数位数与范围后转回 `long`，再与订单 `AmountMinor` 做精确整数相等比对。
- **限额防护**：每笔建单同时校验 `AmountMinor >= policy.MinAmountMinor`、`AmountMinor <= policy.MaxAmountMinor`、单应用日累计限额（Redis 滑动预估 + DB 周期核对）及渠道单笔限额。

### 2.3 订单状态机与资金事实分离

```mermaid
stateDiagram-v2
    [*] --> CREATED: 建单 / 商品页创建草稿
    CREATED --> AWAITING_PAYMENT: 锁定金额、快照与返回策略
    AWAITING_PAYMENT --> PROCESSING: 发起渠道下单成功/等待用户付款
    AWAITING_PAYMENT --> EXPIRED: 超时未发起支付
    AWAITING_PAYMENT --> CANCELLED: 应用/用户主动取消

    PROCESSING --> PAID: 仅限渠道验签通知或服务端查单确认足额成功
    PROCESSING --> FAILED: 渠道明确终态失败(查单确认)
    PROCESSING --> EXPIRED: 订单过期且渠道确认未付款/已关单
    PROCESSING --> CANCELLED: 应用请求关单且渠道确认关闭成功

    PAID --> [*]
    FAILED --> [*]
    EXPIRED --> [*]
    CANCELLED --> [*]
```

#### 状态迁移硬规则

1. **`PAID` 的唯一合法来源**：只能由「验签通过的渠道回调」或「服务端主动向渠道查单/Capture 返回明确成功」触发，且必须同时核对 7 项一致：
   - `Channel` + `Environment`（沙箱/生产严格隔离）
   - `MerchantId` + `ProviderInstanceId`
   - `ApplicationId` + `MerchantOrderNo`
   - `AmountMinor`（必须等于订单应付总额，微信取 `amount.total` 而非优惠后 `payer_total`）
   - `Currency`（忽略大小写规范为大写 ISO 码精确一致）
   - 渠道终态成功判据（见第 6.3 节）
2. **终态单调不可倒退**：所有状态更新使用 `WHERE id = @id AND row_version = @ver`（或条件 `UPDATE ... WHERE status IN (...)`）。一旦进入 `PAID`，任何迟到的 `PENDING`/`CANCELLED`/`EXPIRED`/`FAILED` 通知都必须被忽略（仅记录事件审计），绝不可把 `PAID` 改回未支付。
3. **未知超时不判失败**：向渠道下单、Capture 或关单发生网络超时/5xx 时，`PaymentAttempt` 标记为 `UNKNOWN`，`PaymentOrder` 保持 `PROCESSING`，**严禁改为 `FAILED` 或新建另一笔渠道尝试**；必须交由后台查单收敛。
4. **异常事实保留与告警（绝不静默丢弃实收资金）**：
   - **迟到付款（`LATE_PAID`）**：订单已 `EXPIRED`/`CANCELLED` 但后续收到渠道验签确认的真实收款通知。必须落库 `PaymentTransaction(Type=PAYMENT, IsAnomaly=true)`、给订单打上 `AnomalyFlags |= LATE_PAID`、触发高优运维告警；**不自动把已取消订单静默变为正常履约**（默认进入人工/自动原路退款处置队列，或发送专用 `payment.late_paid` 异常事件，防止应用双发或过期发货）。
   - **重复实收（`DUPLICATE_CAPTURE`）**：同一 `OrderId` 收到第二笔不同 `ChannelTransactionId` 的成功收款。保留第二条 `PaymentTransaction(IsAnomaly=true)`、打标告警、**不再触发第二次 `payment.succeeded` 履约事件**。
   - **金额/币种不符（`AMOUNT_MISMATCH`）**：验签通过但金额或币种与订单不匹配。落库事件标为 `ANOMALY`，订单绝不推进到 `PAID`，立即触发严重告警。
5. **退款与争议正交建模**：退款（Phase 3）使用独立 `PaymentRefund` 表与 `PaymentTransaction(Type=REFUND)`，在事务内按 `已退 + 处理中 + 本次 <= 已确认实收总额` 预留额度，仅更新订单正交字段 `RefundStatus`，不篡改 `Status = PAID`。

### 2.4 分层幂等、事务性 Outbox 与回调/查单统一确认引擎

#### 五层幂等键体系

| 层级 | 范围与唯一键 | 冲突语义 |
| --- | --- | --- |
| 1. 应用写请求幂等 | `(ApplicationId, Operation, IdempotencyKey)` | 同键同请求体摘要返回原结果；同键不同摘要返回 `409 Conflict` |
| 2. 业务订单防重 | `(ApplicationId, AppOrderNo)` | 换了 `IdempotencyKey` 提交同一 `AppOrderNo` 返回 `409 Conflict`（或返回已有订单号提示），防止一笔业务收两次款 |
| 3. 渠道发起幂等 | `PaymentAttempt.MerchantOrderNo` + `ChannelIdempotencyKey` + 未决尝试唯一约束 | 防止双击、重试、超时重发在渠道侧生成双扣款 |
| 4. 渠道事件去重 | `(Channel, Environment, MerchantId, EventId)` | 验签后落库；重复通知在确认已落库后返回成功 ACK |
| 5. 资金入账与履约幂等 | `(Channel, Environment, MerchantId, Type, ChannelTransactionId)` + Outbox `(OrderId, EventType)` | 即使渠道通知与主动查单并发同时到达，或同一笔收款产生多个渠道事件（如支付宝 `TRADE_SUCCESS` 后又发 `TRADE_FINISHED`），仅入账一次、仅生成一条 `payment.succeeded` Outbox 事件 |

#### 统一确认引擎（回调与查单共用同一代码路径）

```text
渠道回调（POST /notify）──► 独立 Payment 验签 ──► 落库 ChannelEvent（去重）──► ACK 渠道
                                                        │
                                                        ▼（同步轻量提交或立即唤醒本地消费者）
主动查单（定时对账 / 应用 sync / 回跳触发）──────► PaymentSettlementService.ApplyVerifiedResultAsync()
                                                        │
                            ┌───────────────────────────┴───────────────────────────┐
                            ▼ 在单个数据库事务内执行：                                │
                1. 校验 7 项业务一致性（商户/应用/单号/金额/币种/环境/状态）           │
                2. 条件插入 PaymentTransaction（防重复流水）                          │
                3. 乐观锁更新 PaymentAttempt & PaymentOrder 状态                     │
                4. 写入 WebhookOutbox（payment.succeeded / failed / expired）        │
                5. 提交事务 ──► 触发 Outbox Worker 异步投递（失败按指数退避重试）      │
                            └───────────────────────────────────────────────────────┘
```

- **绝对不在渠道 HTTP 回调处理线程中同步调用应用 Webhook**：必须先完成本地事务提交并向渠道应答（满足微信支付 5 秒内应答等超时要求），再由独立的 `WebhookOutboxWorker` 投递给应用。应用 Webhook 故障绝不能回滚已确认的 `PAID` 状态，也不能导致渠道判定回调失败而雪崩重试。
- **主动查单防风暴**：
  - 针对同一 `OrderId` 使用分布式锁/单飞锁（Single-Flight，如 Redis `SET NX EX 5` 或 DB 咨询锁）+ 最短查单冷却间隔（默认 3 秒），防止用户狂刷结果页或应用高频 `sync` 触发渠道限流。
  - 后台对账扫单任务对处于 `PROCESSING` 或 `Attempt=UNKNOWN` 的订单按分级频率主动向渠道查单（如创建后 30s、2m、5m、15m、30m、到期前），到期仍未付款则先查单再按渠道能力执行 `ClosePayment`。

### 2.5 功能开关关闭（`payment=false`）时的在途订单结算与排空

依据 `docs/payment-module.md` 与 `docs/payment-security-plan.md`，**关闭开关只撤销入口与新交易授权，不停止独立进程**。

| 能力类别 | `payment = ON` 且服务就绪 | `payment = OFF`（收尾排空期，进程仍运行） | 进程已停妥（离线） |
| --- | --- | --- | --- |
| 管理后台页面与管理 API（提供商/商品/订单管理） | 放行（`platform-admin`） | **立即拒绝**（`404`，前端退出并卸载） | 拒绝（`404`） |
| 模式一建单、模式二创建 Session、公开商品页浏览/下单 | 放行 | **立即拒绝**（`503 PAYMENT_DISABLED` / 商品页 `404`） | 拒绝（`404`/`503`） |
| 未发起渠道支付的收银台确认按钮（`AWAITING_PAYMENT -> PROCESSING`） | 放行 | **立即拒绝**（禁止向渠道发起新扣款），已有未付单走过期/关单 | 拒绝（`503`） |
| 渠道签名回调（`/api/modules/payment/notify/{channel}/{callbackId}`） | 放行 | **继续接收、验签、入账与状态推进** | 不可达（渠道重试） |
| 在途订单后台查单、未付关单与对账 | 运行 | **继续运行，直至所有在途单收敛** | 停止 |
| 已确认订单的 Webhook Outbox 投递与重试 | 运行 | **继续投递，直至全部 `DELIVERED` 或人工确认 `DEAD_LETTER`** | 停止 |
| 应用查单（`GET /orders/{orderNo}`）与票据查询（`POST /tickets/query`） | 放行 | **继续放行（只读）**，保证已付款用户可完成结算 | 不可达（`503`） |
| 已创建订单的结果页（`/pay/result/{resultRef}`）与渠道回跳落地 | 放行 | **继续放行（只读结算与安全回跳）**，禁止二次重试支付 | 不可达 |

**排空完成判据（运维可安全停止 Payment 容器前检查）**：系统管理/运维诊断端点确认：① `PROCESSING` 与未过期 `AWAITING_PAYMENT` 订单数为 0；② `PaymentAttempt` 状态为 `INIT`/`PENDING`/`UNKNOWN` 的记录数为 0；③ `WebhookOutbox` 状态为 `PENDING` 的记录数为 0；④ 无未处置的 `ANOMALY` 告警。

---

## 3. 应用鉴权、临时 Token 与票据安全设计

### 3.1 为什么严禁复用现有认证 Cookie 与 `Application.ClientSecret`

1. **浏览器 Cookie / 登录 JWT 绝不可用于支付 API**：`UserRoleAuthorizationHandler` 和 `BearerAuthorizationHandler` 代表的是终端用户或后台管理员会话，受 CSRF、XSS、角色权限混淆影响；用户浏览器绝不能直接调用应用侧建单/查单/票据兑换接口。
2. **现有 `Application.ClientSecret` 不可直接用于支付授权**：
   - 代码现状（`Handler/BasicAuthorizationHandler.cs`）直接使用明文数据库条件 `Where(app => app.ClientId == clientId && app.ClientSecret == clientSecret)`，既无常量时间校验也无法平滑轮换，且认证失败返回 HTTP 400 OAuth 错误体。
   - 权限域耦合：`ClientSecret` 用于 OIDC/OAuth 登录换取用户身份，泄露或轮换它不应影响资金收款，反之亦然（遵循 `docs/payment-security-plan.md` 第 5 节“现有应用密钥不能自动换取收款、查单或退款权”）。

### 3.2 应用服务端 API 鉴权：独立凭据 + HMAC 请求签名 + 防重放

为每个启用支付的应用颁发独立的支付凭据对：**`PaymentAppKey`（公开键 ID，如 `pk_live_...` / `pk_test_...`）** 与 **`PaymentApiSecret`（256-bit CSPRNG，创建时仅展示一次）**，支持**双密钥并存轮换**（`ACTIVE` + 宽限期 `ROTATING`）。

> **密钥存储说明**：HMAC-SHA256 请求验签需要服务端能还原或持有签名密钥（不可仅存单向慢哈希）。因此 `PaymentApiSecret` 在独立支付服务（或核心受保护密钥库）中使用带认证的信封加密（Data Protection / KMS，绑定 `appId` + `keyId` 用途）存储，永不明文落库、永不写入日志、永不在查询接口回传。

#### 请求头规范

所有 `/api/payment/app/*` 请求（必须经过 HTTPS；本地开发 loopback 例外）须携带以下 HTTP 头：

```http
X-Pay-Key: pk_live_8f3a9c...
X-Pay-Timestamp: 1734592800
X-Pay-Nonce: 9b1deb4d3b7d4bad9bdd2b0d7b3dcb6d
X-Pay-Signature: v1=<hex_hmac_sha256>
Idempotency-Key: <写操作必填，1-128 位 ASCII 可见字符>
```

#### 规范签名串（Canonical String）与校验步骤

```text
CanonicalString =
    HTTP_METHOD + "\n" +
    CANONICAL_PATH_AND_SORTED_QUERY + "\n" +
    X-Pay-Timestamp + "\n" +
    X-Pay-Nonce + "\n" +
    LOWERCASE_HEX(SHA256(RAW_REQUEST_BODY_BYTES))
```

1. **时间窗校验**：解析 `X-Pay-Timestamp`（Unix 秒），仅接受 `|now - ts| <= 300` 秒，超窗返回 `401`。
2. **Nonce 防重放**：要求 `X-Pay-Nonce` 为 16–64 位 ASCII 字母数字/连字符；在 Redis 中以 `SET pay:nonce:{keyId}:{nonce} 1 NX EX 600` 原子占位（Redis 不可用时 fail-closed 返回 `503`，不降级跳过防重放）。若已存在则返回 `401 REPLAY_DETECTED`。
3. **凭据与状态核验**：按 `X-Pay-Key` 查找 `AppPaymentCredential`（状态为 `ACTIVE` 或未过期 `ROTATING`），解封 `PaymentApiSecret`，计算 `HMAC-SHA256(secret, UTF8(CanonicalString))`，使用 `CryptographicOperations.FixedTimeEquals` 常量时间比对。
4. **跨应用隔离绑定**：验签通过后，由服务端中间件将权威 `ApplicationId` 写入内部请求上下文，**忽略请求体或路径中任何试图冒充其他 `appId` 的字段**。所有数据查询强制拼接 `WHERE application_id = @callerAppId`；访问非本应用的 `orderNo`、`productId`、`providerId` 或 `ticket` 一律返回 `404`（不泄露资源存在性）。
5. **限流与审计**：按 `ApplicationId` 与源 IP 双维度限流；连续验签失败触发告警与短暂熔断。

### 3.3 临时 Checkout Token 与浏览器收银台会话（防 URL 泄露 & CSRF）

#### 设计目标

用户从应用携带临时 token 跳转至支付中心打开收银台；必须防止 token 通过浏览器历史、代理日志、Referer 泄露，且不能仅凭 GET URL 就自动触发渠道下单。

#### 令牌规格与 PRG 单次兑换流

- **生成与熵**：256-bit CSPRNG 随机字节，Base64Url 无填充编码，加领域前缀 `chk_`（便于日志扫描与脱敏）。
- **存储**：数据库 `CheckoutToken` **仅存 `SHA-256(rawToken)`**，绝不存明文。
- **TTL 与绑定**：默认 15 分钟（可配置 5–30 分钟，且严格 `<= order.ExpiresAt`）；强绑定 `(ApplicationId, OrderId)`。
- **撤销**：同一订单重新请求生成入口链接时，原子撤销旧 `CheckoutToken`（`RevokedAt = now`）；订单进入终态或应用主动关单时同步失效。
- **单次兑换（PRG，Post/Redirect/Get 变体）**：
  1. 应用引导用户访问 `GET https://<pay-host>/pay/enter?token=chk_...`（或优先支持应用端自动提交 `POST /pay/enter` 表单将 `token` 放在 POST Body 中，彻底避免进入 URL 和服务器访问日志）。
  2. 支付中心服务端验证 `SHA-256(token)` 有效、未过期、未撤销、未消费，且 `payment` 功能开启。
  3. 服务端原子标记 `CheckoutToken.ConsumedAt = now`，创建或复用该订单对应的 `CheckoutSession`，并下发浏览器受限 Cookie：
     - `Set-Cookie: __Host-pay_cs=<sessionSecret>; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=1800`（本地 HTTP 开发退回 `pay_cs` + `Path=/pay`）
     - 同时下发独立可读或页面注入的随机 `csrfToken`（存哈希于 `CheckoutSession.CsrfTokenHash`）。
  4. 返回 **`303 See Other`**，头部附 `Location: /pay/checkout/{sessionPublicId}`、`Cache-Control: no-store`、`Referrer-Policy: no-referrer`。
  5. 浏览器随后在干净的 `/pay/checkout/{sessionPublicId}` 页面加载订单摘要（无需 URL 携带敏感 token，刷新页面仍可通过 `HttpOnly` Cookie 正常查看）。
- **确认支付的 CSRF 防护**：用户点击「确认并前往支付」调用 `POST /api/pay/sessions/{sessionPublicId}/confirm` 时，服务端必须同时校验：① `__Host-pay_cs` Cookie 对应会话有效；② 请求头 `X-Pay-Csrf` 与 `CsrfTokenHash` 常量时间匹配；③ `Origin`（或 `Sec-Fetch-Site: same-origin`）与支付中心公开站点一致。**绝不允许 GET 请求创建渠道支付单。**

### 3.4 支付票据（Payment Ticket）安全设计

- **用途**：供模式二 A（`APP_TICKET`）及模式二 B 降级回跳使用，使应用后端在用户回跳后能将当前浏览器请求关联到支付中心订单并拉取权威状态。
- **核心原则**：**票据不是付款证明**，无论订单为 `PROCESSING`、`PAID`、`FAILED` 还是 `EXPIRED` 都可签发对应票据。
- **规格**：
  - 256-bit CSPRNG + Base64Url + 前缀 `ptk_`；数据库仅存 `SHA-256(rawTicket)`。
  - 强绑定 `(ApplicationId, OrderId)`，只能用于 `POST /api/payment/app/tickets/query` 只读接口。
  - **强制双因素校验**：查询票据时**必须**同时携带第 3.2 节的合法应用服务端 HMAC 签名，且签名对应的 `ApplicationId` 必须等于票据绑定的 `ApplicationId`。单独泄露 URL 中的 `payment_ticket` 无法读取任何订单信息。
  - **TTL 与可重复轮询**：默认 TTL **10 分钟**（可配置 5–15 分钟），在有效期内允许应用后端重复只读轮询（受应用限流保护）；同时提供可选 `ack=true` 或独立撤销接口，允许应用在拿到终态后主动撤销票据。
  - **防泄露要求**：回跳响应设置 `Referrer-Policy: no-referrer` 与 `Cache-Control: no-store`；在接入文档中强制要求应用前端/回调页读取 `payment_ticket` 后立即通过后端换取站内态并调用 `history.replaceState` 清除 URL 参数，严禁写入前端埋点或第三方分析脚本。

### 3.5 Webhook 签名、投递策略与出站 SSRF 防护

#### 签名格式与验签指引

- 每个应用拥有独立的 `WebhookSecret`（256-bit 随机，支持双密钥轮换，与 `PaymentApiSecret` 隔离）。
- 投递请求头：
  ```http
  Content-Type: application/json; charset=utf-8
  User-Agent: AuthCenter-Payment-Webhook/1.0
  X-Pay-Event-Id: evt_01J...
  X-Pay-Event-Type: payment.succeeded
  X-Pay-Key-Id: whk_...
  X-Pay-Timestamp: 1734592900
  X-Pay-Signature: v1=<hex_hmac_sha256(webhookSecret, timestamp + "." + rawBody)>
  ```
- 应用端验收规范：对原始请求体字节做常量时间 HMAC-SHA256 验签、校验 `|now - timestamp| <= 300s`、按 `X-Pay-Event-Id` 与 `orderNo` 幂等入库后尽快返回 `2xx`（建议 3 秒内）。
- **投递语义**：**至少一次（At-Least-Once）**。仅当应用返回 HTTP `200–299` 视为 `DELIVERED`；超时、网络错误、3xx/4xx/5xx 均按指数退避重试（例如 `5s -> 15s -> 45s -> 2m -> 5m -> 15m -> 30m -> 1h`，最多 10 次，覆盖约 2–4 小时），耗尽后进入 `DEAD_LETTER` 并告警，支持平台管理员手动重放。

#### 严格的出站 SSRF 与 DNS Rebinding 防护

1. **配置期校验**：`AppPaymentPolicy.NotifyUrl` 只能由平台管理员配置；生产环境强制 `https://` 且端口仅限 `443`（非生产环境可显式开启配置允许 loopback 联调），拒绝含 `userinfo`、IP 字面量内网地址、非规范主机名及通配符的 URL。
2. **发送期连接层 IP 校验（防 DNS Rebinding）**：
   - 独立支付服务的 Webhook `HttpClient` 使用自定义 `SocketsHttpHandler`：`AllowAutoRedirect = false`（严禁跟随 301/302/307/308）、`UseCookies = false`、`UseProxy = false`、严格校验服务器 TLS 证书。
   - 在 `ConnectCallback` 中自行解析 DNS，**检查返回的每一个 `IPAddress`**，拒绝以下任意网段（含 IPv4-mapped IPv6 `::ffff:0:0/96` 解映射后复检）：
     - 回环：`127.0.0.0/8`、`::1`
     - 私网：`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`fc00::/7`
     - 链路本地与云元数据：`169.254.0.0/16`（含 `169.254.169.254`）、`fe80::/10`
     - CGNAT / 未指定 / 广播 / 组播：`100.64.0.0/10`、`0.0.0.0/8`、`224.0.0.0/4`、`ff00::/8`
   - 校验通过后直接使用该已验证的 `IPAddress` 建立 TCP `Socket` 连接，并将原始域名传入 TLS SNI，彻底消除 DNS Rebinding TOCTOU。
3. **资源上限与隔离**：连接超时 3 秒、总请求超时 10 秒、仅读取最多 4 KiB 响应体即丢弃、单应用并发投递数与失败熔断限制；Compose 部署中仅通过 `payment-egress` 网卡出站，避免探测 `payment-internal` 或宿主机服务。

---

## 4. 模式一与模式二完整时序与 API 草案

### 4.1 两种模式与返回/通知策略组合矩阵

| 模式 | 发起方式 | `returnMode` | `notifyMode` | 合法性及约束说明 |
| --- | --- | --- | --- | --- |
| **模式一**（应用定义商品） | 应用后端建单 → 携带 token 跳收银台 | `CENTER_RESULT`（默认）或 `APP_TICKET` | `WEBHOOK` / `POLL` / `BOTH`（推荐 `BOTH`） | 应用后端决定金额、币种、商品快照与 `providerId`；若 `notifyMode` 含 `WEBHOOK`，应用必须已配置 `NotifyUrl`；应用查单始终可用 |
| **模式二**（中心定义商品） | 应用后端创建 Session 跳转 | `APP_TICKET`（路径 A） | `POLL` 或 `BOTH` | 支付后带票据回应用 `returnUrl`，应用用票据+HMAC 凭证轮询；可同时开 `WEBHOOK` 兜底 |
| **模式二**（中心定义商品） | 应用后端创建 Session 跳转 | `CENTER_RESULT`（路径 B） | `WEBHOOK` 或 `BOTH`（**必填含 `WEBHOOK`**） | 支付后回中心结果页，推送 Webhook 获 2xx 后自动跳转 `returnUrl`；未配置 `NotifyUrl` 时**拒绝**选择“推送后跳转”策略（`422`） |
| **模式二**（中心定义商品） | 用户直接进入商品页 `/pay/p/{publicId}` | 强制使用商品 `DefaultReturnMode` | 强制使用商品 `DefaultNotifyMode` | **严禁从 URL 查询参数读取** `returnUrl`、`returnMode`、`amount` 或 `state`（防开放重定向与篡改） |

### 4.2 模式一：商品由应用端定义（完整时序）

```mermaid
sequenceDiagram
    autonumber
    actor User as 用户浏览器
    participant App as 应用前端/后端
    participant Core as AuthCenter 网关
    participant Pay as 独立 Payment 服务
    participant Ch as 支付提供商(Stripe/PayPal/支付宝/微信)

    User->>App: 选择商品与支付方式
    App->>Core: POST /api/payment/app/orders (HMAC签名 + Idempotency-Key + 金额/币种/商品快照/providerId)
    Core->>Core: 校验 payment=ON、HMAC 签名、Nonce 防重放、Provider 归属与激活状态
    Core->>Pay: 内网转发建单请求 (最小上下文 + 密文引用)
    Pay->>Pay: 校验限额/币种/returnUrl白名单/幂等键，创建 PaymentOrder(AWAITING_PAYMENT) + CheckoutToken(Hash)
    Pay-->>Core: orderNo, checkoutToken, enterUrl, expiresAt
    Core-->>App: 返回 orderNo, enterUrl (或 token), expiresAt

    App-->>User: 重定向/POST 表单提交至 /pay/enter (携带 checkoutToken)
    User->>Core: POST/GET /pay/enter
    Core->>Pay: 单次兑换 checkoutToken -> 创建 CheckoutSession
    Pay-->>Core: sessionPublicId, sessionSecret, csrfToken
    Core-->>User: 303 See Other /pay/checkout/{sessionPublicId} (Set-Cookie __Host-pay_cs HttpOnly SameSite=Lax)

    User->>Core: POST /api/pay/sessions/{sessionPublicId}/confirm (用户确认支付 + Cookie + X-Pay-Csrf)
    Core->>Pay: 校验开关/CSRF/会话，创建唯一 PaymentAttempt(INIT)
    Pay->>Ch: 解封 ProviderSettings，调用渠道下单 (带 MerchantOrderNo 幂等)
    Ch-->>Pay: 返回渠道收银台 URL 或二维码内容
    Pay->>Pay: 更新 Attempt=PENDING, Order=PROCESSING
    Pay-->>User: 返回跳转 URL 或渲染二维码

    User->>Ch: 完成渠道授权/付款
    par 异步服务端通知（权威路径）
        Ch->>Core: POST /api/modules/payment/notify/{channel}/{callbackId}
        Core->>Pay: 转发原始字节与白名单签名头验签
        Pay->>Pay: 验签 + ChannelEvent 去重 + 核对7项一致 + 同事务写入 Ledger/Order=PAID/WebhookOutbox
        Pay-->>Ch: 应答成功 (支付宝 success / 其余 204)
        Pay->>App: WebhookOutboxWorker 异步推送签名事件 (payment.succeeded)
        App->>App: 验签 + 幂等履约
        App-->>Pay: 返回 200 OK (标记 DELIVERED)
    and 浏览器回跳与轮询兜底
        Ch-->>User: 跳回 /pay/return/{channel}/{attemptPublicId} (或 QR 页轮询结果)
        User->>Core: 访问回跳/结果页 (/pay/result/{resultRef})
        Core->>Pay: 读权威状态（必要时受限单飞查单/PayPal Capture）
        Pay-->>User: 展示权威状态；按配置跳转已登记 returnUrl
        App->>Core: 兜底轮询 GET /api/payment/app/orders/{orderNo} (HMAC签名)
        Core->>Pay: 查询权威状态
        Pay-->>App: 返回 PAID + amountMinor + currency + paidAt
    end
```

### 4.3 模式二：商品由支付中心定义（路径 A 与路径 B 时序）

#### 入口说明

- **入口 1（应用跳转）**：应用后端调用 `POST /api/payment/app/checkout-sessions`（携带 `productPublicId`、可选 `providerId`、可选 `appOrderNo`、`returnMode`、`returnUrl`（须在白名单内）、不透明 `state`、可选 `externalUserRef`），支付中心按商品当前版本**快照价格与币种**，创建订单并返回一次性 `checkoutToken`/`enterUrl`；用户经 `/pay/enter` PRG 兑换后进入 `/pay/checkout/{sessionPublicId}`。
- **入口 2（用户直达商品页）**：用户直接打开 `/pay/p/{productPublicId}`，前端调用 `GET /api/pay/store/products/{productPublicId}` 展示价格、币种与可用提供商列表。用户选择提供商并点击支付时，前端提交 `POST /api/pay/store/checkouts`（携带公开商品 ID、所选 `providerId` 与防刷校验/可选登录态），服务端从商品表读取权威价格、默认 `returnMode`/`notifyMode`/`returnUrl`，创建订单与 `CheckoutSession`，并签发 `__Host-pay_cs` Cookie 后发起渠道下单。

#### 返回路径 A（`APP_TICKET`：带票据跳回应用，应用轮询）

```mermaid
sequenceDiagram
    autonumber
    actor User as 用户浏览器
    participant Core as AuthCenter / 支付中心
    participant Pay as 独立 Payment 服务
    participant Ch as 支付提供商
    participant App as 应用后端/前端

    Note over User,Ch: 用户在渠道完成支付（或取消/失败）
    Ch-->>User: 浏览器回跳 /pay/return/{channel}/{attemptPublicId}
    User->>Core: GET /pay/return/{channel}/{attemptPublicId} (附 __Host-pay_cs Cookie)
    Core->>Pay: 处理渠道回跳（不信任 URL 参数状态！）
    Pay->>Pay: 若仍为 PROCESSING：PayPal 已批准则服务端 Capture，其余渠道受限单飞查单一次(3s)
    Pay->>Pay: 为 (appId, orderNo) 签发短时 PaymentTicket(ptk_..., 存Hash)
    Pay-->>Core: 返回 redirectUrl = returnUrlSnapshot + ?payment_ticket=...&state=...
    Core-->>User: 303 See Other -> 应用已登记 returnUrl (no-referrer + no-store)

    User->>App: 浏览器到达应用回调页 (含 payment_ticket & state)
    App->>App: 校验 state(防CSRF)，前端立即擦除 URL 中 ticket
    loop 轮询直至终态（推荐退避 1s -> 2s -> 5s，前端只轮询应用自己后端）
        App->>Core: POST /api/payment/app/tickets/query (HMAC签名 + ticket)
        Core->>Pay: 校验 HMAC 对应的 appId == ticket.ApplicationId
        Pay-->>App: 返回权威状态(PROCESSING/PAID/FAILED/EXPIRED) + 订单金额/币种/orderNo
    end
    App->>App: 仅在 status == PAID 且金额/币种/归属一致时幂等履约
```

#### 返回路径 B（`CENTER_RESULT`：中心结果页，推送应用成功后跳转）

```mermaid
sequenceDiagram
    autonumber
    actor User as 用户浏览器
    participant Core as AuthCenter / 支付中心
    participant Pay as 独立 Payment 服务
    participant Ch as 支付提供商
    participant App as 应用后端

    Ch-->>User: 浏览器回跳 /pay/return/{channel}/{attemptPublicId} (或 QR 页完成)
    User->>Core: 重定向至 /pay/result/{resultRef} (附 __Host-pay_cs Cookie)
    loop 结果页前端轮询 GET /api/pay/orders/result/{resultRef} (每 2s)
        Core->>Pay: 读取订单权威状态 + WebhookOutbox 投递状态
        Note over Pay,Ch: 订单 PAID 仅来自渠道验签回调或服务端受限查单
        Pay-->>User: { orderStatus, webhookStatus, waitRemainingSec, redirectReady, returnUrl? }
    end

    Note over Pay,App: 订单确认 PAID 后，Outbox Worker 立即向应用 NotifyUrl 推送签名 Webhook
    Pay->>App: POST NotifyUrl (X-Pay-Signature, payment.succeeded)
    alt 应用在等待窗口内(默认15s)返回 2xx
        App-->>Pay: 200 OK
        Pay->>Pay: WebhookOutbox = DELIVERED，签发可选兜底 ticket
        Pay-->>User: 下次轮询返回 redirectReady=true + 安全 returnUrl
        User->>App: 自动跳转至应用已登记 returnUrl (可附 state/ticket)
    else 应用超时/非2xx（Webhook 失败或延迟）
        Pay->>Pay: 保持订单 PAID（绝不回滚！），Outbox 进入后台指数退避重试
        Pay-->>User: 超时后显示「支付已成功，等待应用确认」并提供安全「返回应用」按钮(附兜底 ticket)
    end
```

### 4.4 API 草案

#### A. 应用服务端 API（`/api/payment/app/*` — 强制 HMAC 签名 + TLS，绕过 Browser Session）

| 方法与路径 | 用途 | 核心请求参数 | 核心响应字段 |
| --- | --- | --- | --- |
| `POST /api/payment/app/orders` | **模式一**创建订单与临时 token | `Idempotency-Key`(Header), `appOrderNo`, `amountMinor`, `currency`, `subject`(<=128), `description`(<=512), `providerId`, `returnMode?`, `returnUrl?`, `notifyMode?`, `state?`(<=256), `externalUserRef?`(<=128), `expiresInSeconds?`(300–3600) | `orderNo`, `status`, `amountMinor`, `currency`, `checkoutToken`, `enterUrl`, `expiresAt` |
| `POST /api/payment/app/checkout-sessions` | **模式二**应用创建商品收银台会话 | `Idempotency-Key`(Header), `productPublicId`, `providerId?`, `appOrderNo?`, `returnMode`, `returnUrl?`, `notifyMode?`, `state?`, `externalUserRef?`, `expiresInSeconds?` | `orderNo`, `productPublicId`, `amountMinor`, `currency`, `checkoutToken`, `enterUrl`, `expiresAt` |
| `GET /api/payment/app/orders/{orderNo}` | 按支付中心单号查询权威状态 | 路径 `orderNo` | `orderNo`, `appOrderNo`, `mode`, `status`, `refundStatus`, `amountMinor`, `currency`, `providerId`, `channel`, `paidAt`, `expiresAt`, `createdAt` |
| `GET /api/payment/app/orders/by-app-order/{appOrderNo}` | 按应用业务单号查询（推荐用于 `Idempotency-Key` 丢失后恢复） | 路径 `appOrderNo` | 同上 |
| `POST /api/payment/app/orders/{orderNo}/sync` | 请求支付中心向渠道查单一次 | 无（受单飞锁与每单冷却 3s 限流） | 同上 + `syncedAt`（**不返回渠道原始报文**） |
| `POST /api/payment/app/orders/{orderNo}/close` | 关闭未付款订单 | `Idempotency-Key`(Header), `reason?` | `orderNo`, `status`（若实际已付款则返回 `409 ORDER_ALREADY_PAID` 并返回权威状态） |
| `POST /api/payment/app/tickets/query` | **模式二 A**凭票据查询绑定订单状态 | `{ "ticket": "ptk_...", "revokeAfterTerminal": false }` | `orderNo`, `appOrderNo`, `status`, `amountMinor`, `currency`, `paidAt`, `ticketExpiresAt` |
| `GET /api/payment/app/events/{eventId}` | 按事件 ID 补查 Webhook 投递载荷 | 路径 `eventId` | `eventId`, `eventType`, `orderNo`, `payload`, `deliveryStatus`, `createdAt` |

#### B. 用户浏览器 / 收银台 API（`/api/pay/*` — 独立于管理端，不接受应用 Secret）

| 方法与路径 | 鉴权方式 | 用途 |
| --- | --- | --- |
| `POST /pay/enter` & `GET /pay/enter?token=...` | 一次性 `checkoutToken` | PRG 兑换 token → 写 `__Host-pay_cs` Cookie → `303` 跳 `/pay/checkout/{sessionPublicId}` |
| `GET /api/pay/store/products` | 公开（按可选 `appSlug` 过滤上架商品） | 仅返回公开目录字段（`publicId`, `name`, `description`, `amountMinor`, `currency`, `providers[]` 公开显示名/渠道） |
| `GET /api/pay/store/products/{publicId}` | 公开（或按商品 `requireLogin` 要求登录） | 商品详情与允许的支付方式列表 |
| `POST /api/pay/store/checkouts` | CSRF + 来源校验 + 速率限制（若 `requireLogin` 则校验登录态） | 模式二直达商品页建单并签发 `__Host-pay_cs` Cookie，返回 `sessionPublicId` |
| `GET /api/pay/sessions/{sessionPublicId}` | `__Host-pay_cs` Cookie 绑定校验 | 读取收银台安全摘要（商品名、格式化金额、币种、剩余时间、可选提供商、当前支付动作/二维码） |
| `POST /api/pay/sessions/{sessionPublicId}/confirm` | `__Host-pay_cs` Cookie + `X-Pay-Csrf` + `Origin` 校验 | 确认选择提供商并发起渠道支付，返回渠道跳转 URL 或二维码数据 |
| `GET /pay/return/{channel}/{attemptPublicId}` | `__Host-pay_cs` Cookie（无 Cookie 时仅执行安全落库查单并引导结果页，不泄露敏感信息） | 渠道浏览器同步回跳落点；执行受限查单/PayPal Capture 后按 `returnMode` 跳回应用（`APP_TICKET`）或中心结果页（`CENTER_RESULT`） |
| `GET /api/pay/orders/result/{resultRef}` | 不可枚举 `resultRef` + 优先绑定 `__Host-pay_cs` Cookie | 结果页只读状态轮询：返回订单状态、脱敏摘要、Webhook 投递状态、`redirectReady` 与允许的跳转目标 |

#### C. 平台管理员 API（`/api/modules/payment/*` — 保持 `ManagementScope.PlatformPolicy` + `payment` 开关版本校验）

在现有 `/providers`、`/events` 基础上扩展：
- `GET/PUT /api/modules/payment/apps/{appId}/policy`：管理应用支付总开关、限额、允许币种、允许模式、`ReturnUrls` 白名单、`NotifyUrl`。
- `POST /api/modules/payment/apps/{appId}/credentials/rotate` & `DELETE .../credentials/{keyId}`：签发/轮换/吊销独立 `PaymentApiSecret` 与 `WebhookSecret`（明文仅本次响应返回一次）。
- `GET/POST/PUT /api/modules/payment/products` & `POST .../products/{id}/status`：管理模式二商品与上下架。
- `GET /api/modules/payment/orders` & `GET /api/modules/payment/orders/{orderNo}`：订单、支付尝试、资金账本与异常排查视图。
- `GET /api/modules/payment/webhooks` & `POST /api/modules/payment/webhooks/{eventId}/replay`：Webhook 投递队列、死信查看与人工重放。

### 4.5 统一错误语义与 HTTP 状态码

所有支付 API 返回真实 HTTP 状态码与固定脱敏结构 `{ "code": "ERROR_CODE", "message": "...", "traceId": "..." }`，绝不回传底层堆栈、渠道原始错误或跨应用信息：

| HTTP 状态码 | 典型错误码 | 触发场景 |
| --- | --- | --- |
| `400` | `INVALID_ARGUMENT`, `INVALID_AMOUNT`, `UNSUPPORTED_CURRENCY` | 金额非正整数、字段超长、含控制字符、币种精度/支持范围不合法 |
| `401` | `INVALID_SIGNATURE`, `TIMESTAMP_EXPIRED`, `REPLAY_DETECTED`, `INVALID_KEY` | HMAC 验签失败、时间窗超 ±300s、Nonce 重复、密钥已吊销 |
| `403` | `APP_PAYMENT_DISABLED`, `MODE_NOT_ALLOWED`, `LIMIT_EXCEEDED`, `CSRF_INVALID` | 应用未开通支付或该模式、超过单笔/日限额、收银台 CSRF/Origin 失败 |
| `404` | `ORDER_NOT_FOUND`, `PROVIDER_NOT_FOUND`, `PRODUCT_NOT_FOUND`, `TICKET_NOT_FOUND` | 资源不存在、**跨应用访问**、或模块未安装/已关闭 |
| `409` | `IDEMPOTENCY_CONFLICT`, `DUPLICATE_APP_ORDER_NO`, `ORDER_ALREADY_PAID`, `ORDER_STATE_CONFLICT` | 幂等键参数冲突、重复业务单号、试图关闭已付款订单、开关版本并发冲突 |
| `410` | `TOKEN_EXPIRED`, `TOKEN_CONSUMED`, `TICKET_EXPIRED`, `ORDER_EXPIRED` | 临时 token 过期/已用、票据过期、订单已过期 |
| `422` | `RETURN_URL_NOT_ALLOWED`, `NOTIFY_URL_REQUIRED`, `PROVIDER_NOT_CONFIGURED` | 返回地址不在精确白名单、要求推送后跳转但未配 `NotifyUrl`、提供商未配置出站 API 凭据 |
| `429` | `RATE_LIMITED`, `SYNC_COOLDOWN` | 超过应用/IP/单订单查单频控 |
| `503` | `PAYMENT_DISABLED`, `PAYMENT_SERVICE_UNAVAILABLE`, `CHANNEL_UNAVAILABLE` | 功能开关已关闭（拒绝新建单）、独立支付进程离线、渠道网关超时 |

### 4.6 返回地址白名单（防开放重定向）

- **独立字段**：应用支付返回地址存储在 `AppPaymentPolicy.ReturnUrls`，**不复用 `Application.RedirectUrls`**（因现有 `Utils/RedirectUriPolicy.cs` 为兼容 OAuth 允许 `/*` 通配符）。
- **精确匹配规则**：
  - 生产环境强制 `https://`，禁止 `javascript:`、`data:`、`//example.com` 协议相对地址、含 `@`（userinfo）、`#`（fragment）、`\`、`*` 通配符或控制字符。
  - 校验请求传入的 `returnUrl` 时，按 **Scheme + 规范化 IDN Host + Port + 精确 Path**（禁止 `..` 路径穿越，忽略末尾无关参数或要求无查询串由白名单显式登记）与 `AppPaymentPolicy.ReturnUrls` 精确比对。
  - 回跳时只由服务端按标准 URL 编码追加 `payment_ticket` 与 `state`（限定 `state` 长度 ≤ 256 且仅允许安全 ASCII 字符），严禁字符串直接拼接。

---

## 5. 前端页面、路由隔离与权限模型

### 5.1 路由与权限严格分离

| 路由前缀 | 目标受众 | 守卫策略 | 菜单与布局 | 开关关闭时行为 |
| --- | --- | --- | --- | --- |
| `/payment/*`（现有管理中心） | 仅直属 `built-in` 的 `platform-admin` | 复用现有 `guard.ts`：强校验 `isPlatformAdmin` + `features.paymentReady` + 版本一致性，每 25s 复核 | 管理后台侧边栏，无支付代码进入普通用户首屏包 | 立即清空内存数据、卸载动态路由并跳 `/403` |
| `/pay/p/:publicId`、`/pay/store/:appSlug` | 终端用户 / 访客 | **独立公开布局路由**（不走管理守卫，不拉取 `/api/system/features`） | 极简独立收银台布局，无管理导航、不读取也不依赖管理 Cookie | API 返回 `404`/`503`，展示「支付服务暂未开放」 |
| `/pay/enter`、`/pay/checkout/:sessionPublicId` | 持有有效 `checkoutToken` / `__Host-pay_cs` 的用户 | 仅校验受限收银台 Cookie，**绝不继承 AuthCenter 管理员权限** | 同上 | 已提交未付款的拒绝新确认；已付款单跳结果页 |
| `/pay/result/:resultRef` | 已创建/已付款订单的终端用户 | 凭不可枚举 `resultRef`（优先校验 Cookie）只读展示 | 同上 | **在途/已付订单保持可读与安全回跳**，直至排空完成 |

> **关键代码改动提示**：需修改 `web/src/router/routes/index.ts` 与 `web/src/router/guard.ts`，确保 `isPaymentPath(path)` **只匹配 `/payment` 及 `/payment/*`（管理端）**，不误拦 `/pay/*`（用户侧），且用户侧 `/pay/*` 页面以完全独立的路由懒加载 chunk（或独立静态子包，遵循 `docs/payment-security-plan.md` 第 3 节）交付，普通登录页与工作台零加载。

### 5.2 管理后台页面规划（`/payment/*`）

在现有 `web/src/views/system/module-page.vue` 双标签（支付提供商、回调记录）基础上分阶段扩展为：
1. **支付提供商**：沿用多实例配置、应用绑定与回调地址展示；新增「配置能力标识」（仅验签 `v1` vs 完整下单/查单 `v2`）及软停用状态。
2. **应用支付设置**：按应用管理支付总开关、模式权限（模式一/二）、单笔/日限额、币种白名单、精确 `ReturnUrls`、`NotifyUrl`，以及独立 `PaymentApiSecret` / `WebhookSecret` 的只写签发与轮换弹窗（明文仅展示一次）。
3. **商品目录（模式二）**：新增/编辑/上下架商品，选择归属应用与该应用已绑定的提供商实例，配置默认返回策略（`APP_TICKET` / `CENTER_RESULT`）。
4. **订单与资金流水**：按订单号/应用单号/状态/异常标记检索，查看关联尝试、不可变资金流水，支持平台管理员手动触发查单与异常处置备注（**无“手动改为已付款”按钮**）。
5. **回调与 Webhook 投递**：分设「渠道入站回调」与「应用出站 Webhook 队列/死信」子视图，支持查看失败状态码与人工触发重放。

### 5.3 用户侧页面安全约束（`/pay/*`）

- 所有 `/pay/*` 页面响应强制下发安全头：
  - `Referrer-Policy: no-referrer`
  - `Cache-Control: no-store`
  - `X-Frame-Options: DENY` 与 `Content-Security-Policy: frame-ancestors 'none'; default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'`
  - **严禁引入任何第三方统计、广告、CDN 脚本或未校验的外链图标**。
- 商品名称、描述一律作为纯文本插值渲染，严禁 `v-html`。
- 扫码类支付（如微信 Native / 支付宝预下单）由前端使用本地无网络库将服务端返回的二维码链接渲染为 Canvas/SVG，不将支付链接发给第三方二维码生成服务。

---

## 6. 与现有 Provider 实例、回调及独立 Payment 服务的衔接

### 6.1 内部契约从 `payment-v3` 演进到 `payment-v4`

1. **契约头升级**：`X-Module-Contract: payment-v4`（`/health` 返回 `payment-v4`）。核心在调用前校验契约版本一致。
2. **服务间认证与防伪造**：在 `docker-compose.payment.yaml` 与独立部署中新增内网共享认证密钥（`Payment__InternalAuthKey`，或 mTLS），核心发往独立 Payment 服务的每个请求携带带时间戳与 `featureVersion` 的内部 HMAC 头，防止同一内网被攻陷的其他容器直调 Payment 服务。
3. **实盘部署门控**：Payment 服务启动读取 `Payment__LiveTradingEnabled`（默认 `false`）。当为 `false` 时，任何绑定 `Live` 环境的 Provider 实例在 `CreatePayment` 时一律返回 `403 LIVE_TRADING_DISABLED`（沙箱实例与已有回调验签不受影响）。
4. **职责边界清晰化**：
   - **Core（AuthCenter）**：负责平台管理员认证与 TOTP 开关、应用支付 HMAC 验签与防重放、管理端 `Provider`/`PaymentBinding` 元数据持久化、公网入口路由（`/notify`、`/api/payment/app/*`、`/api/pay/*`）转发与限流。
   - **独立 Payment 服务**：负责 Data Protection 密钥环与渠道凭据加解密、渠道适配器（下单/查单/Capture/关单/验签）、`PaymentDbContext`（订单/商品/尝试/账本/票据/Token/Outbox）持久化、后台查单对账与 Webhook Outbox 投递 Worker。

### 6.2 统一适配器接口 `IPaymentChannelAdapter`

将当前 `Modules/Payment/Provider.cs`（仅含 `VerifyAsync`）扩展为能力声明式适配器接口，适配器**绝不直接读写订单表或修改用户权限**：

```csharp
[Flags]
internal enum ChannelCapabilities
{
    None = 0,
    VerifyWebhook = 1 << 0,
    CreateHostedRedirect = 1 << 1,
    CreateQrCode = 1 << 2,
    QueryPayment = 1 << 3,
    ClosePayment = 1 << 4,
    ServerCapture = 1 << 5, // 如 PayPal Orders v2 批准后需服务端 Capture
    Refund = 1 << 6         // Phase 3
}

internal interface IPaymentChannelAdapter
{
    string Channel { get; }
    string Merchant { get; }
    string Environment { get; } // "SANDBOX" | "LIVE"
    ChannelCapabilities Capabilities { get; }

    ValueTask<VerifiedChannelEvent> VerifyNotificationAsync(
        IHeaderDictionary headers, byte[] rawBody, string contentType, CancellationToken ct);

    ValueTask<ChannelCreateResult> CreatePaymentAsync(
        ChannelCreateRequest request, CancellationToken ct);

    ValueTask<ChannelQueryResult> QueryPaymentAsync(
        ChannelQueryRequest request, CancellationToken ct);

    ValueTask<ChannelCaptureResult> CapturePaymentAsync(
        ChannelCaptureRequest request, CancellationToken ct); // 仅声明 ServerCapture 时可用

    ValueTask<ChannelCloseResult> ClosePaymentAsync(
        ChannelCloseRequest request, CancellationToken ct);   // 仅声明 ClosePayment 时可用
}
```

- `VerifiedChannelEvent`（升级自现有 `Notice`）必须标准化输出：
  `EventId`, `EventType`, `Merchant`, `Environment`, `MerchantOrderNo`, `ChannelPaymentId`, `ChannelTransactionId`, `AmountMinor`, `Currency`, `NormalizedStatus` (`SUCCEEDED` / `PENDING` / `FAILED` / `CLOSED` / `IGNORED`), `OccurredAt`。

### 6.3 四渠道凭据扩展（`ProviderSettings.v2`）与首期成功判据

保留现有 `ProviderSettings.v1` 密文解封兼容性（老实例仍可验签回调，但在补全出站 API 凭据升级为 `v2` 前，其 `Capabilities` 仅包含 `VerifyWebhook`，不允许被选为新订单的收款实例）：

| 渠道 | 现有 `v1` 验签字段 | `v2` 新增出站下单/查单字段 | 首期支持方式 | 权威成功判据（缺一不可） | 严禁视为成功 |
| --- | --- | --- | --- | --- | --- |
| **Stripe** | `AccountId`, `WebhookSecret`, `LiveMode` | `SecretKey`（`sk_test_`/`sk_live_`，须与 `LiveMode` 一致） | Checkout Session 托管跳转 | 验签通过 + `livemode` 匹配 +（如有 `account`）匹配 + `checkout.session.completed`（且 `payment_status == "paid"`）或 `checkout.session.async_payment_succeeded` / `payment_intent.succeeded` + 金额/币种/`client_reference_id` 一致 | 仅 `checkout.session.completed` 但 `payment_status == "unpaid"`（异步支付未到账）；浏览器跳转到 `success_url` |
| **PayPal** | `MerchantId`, `WebhookId`, `ClientId`, `ClientSecret`, `Environment` | 无需新增（已有 OAuth 凭据，需严格按 `Environment` 锁定官方沙箱/生产域名） | Orders v2 托管跳转 + 回跳后服务端 Capture | 官方回传验签 `SUCCESS` 或服务端 Capture/查单返回 `COMPLETED` + `PAYMENT.CAPTURE.COMPLETED` + `payee.merchant_id`、`custom_id`/`invoice_id`、Capture 金额与币种一致 | `CHECKOUT.ORDER.APPROVED`（仅为买家授权未扣款）；`PENDING` |
| **支付宝** | `SellerId`, `AppId`, `PublicKey` | `AppPrivateKey`（PKCS8 RSA2 ≥2048 位）、`Environment`（`Sandbox`/`Live`） | 电脑网站支付（Page Pay）/ 手机网站支付（Wap Pay）/ 当面付预下单 QR | 表单参数排序 RSA2 验签通过 + `app_id`/`seller_id`/`out_trade_no` 一致 + `total_amount` 精确等于订单总额 + `trade_status` 为 `TRADE_SUCCESS` 或 `TRADE_FINISHED`；落库后返回纯文本 `success` | 同步回跳 URL 参数；`WAIT_BUYER_PAY`；把 `TRADE_FINISHED` 当作二次收款重复履约 |
| **微信支付** | `MerchantId`, `AppId`, `PublicKeyId`, `PublicKey`, `ApiV3Key` | `MerchantPrivateKey`、`MerchantCertSerialNo` | API v3 Native（扫码）优先；按商户资质支持 H5 | 请求头 RSA 验签 + ±300s 时间窗 + AES-256-GCM 认证解密 + `appid`/`mchid`/`out_trade_no` 一致 + `trade_state == "SUCCESS"` + `amount.total == AmountMinor` 且 `currency == Currency` | 仅解密成功未验签；用优惠后 `payer_total` 代替 `amount.total`；**JSAPI/小程序延后至后续阶段**（依赖微信 openid 上下文，不伪装为通用跳转） |

### 6.4 回调地址与多实例绑定衔接

- 保持现有公网回调路由 `/api/modules/payment/notify/{channel}/{callbackId:guid}` 不变，已配置的渠道后台无需更改 URL。
- 核心接收到回调后，按 `CallbackId` 查出对应绑定（**包含已软停用的绑定**，仅忽略从未存在的 `CallbackId`），将 `ProviderInstance`、`PaymentSettings`、`ApplicationId`、`ProviderId` 及原始请求转发给 Payment 服务 `POST /v4/notify/{channel}/{instance}`，由 Payment 服务完成验签、事件去重、7 项一致性核对、订单确认与 Outbox 入队，全部提交后再向渠道返回 ACK。

---

## 7. 迁移策略、分阶段实施与测试验收重点

### 7.1 数据库迁移与零破坏兼容

1. **Core DB 增量迁移（`AuthCenterDbContext`）**：
   - 新增 `AppPaymentCredentials` 表。
   - 修改 `PaymentBindings`：`ApplicationId` 外键改为 `DeleteBehavior.Restrict`，新增 `IsActive`（默认 `true`）、`DisabledAt` 字段。
   - 不在 `AuthCenterDbContext` 中添加订单、商品、票据、Outbox 表。
2. **Payment DB 独立初始化（`PaymentDbContext`）**：
   - 在 `docker-compose.payment.yaml` 中为 `payment` 服务配置独立连接串 `Payment__DatabaseConnection`（指向独立数据库 `authcenter_payment` 或同实例独立 schema + 专用受限账号，绝不授权访问 `public` 中的用户/会话/证书表）。
   - 提供显式迁移命令/启动参数（如 `dotnet Payment.dll --migrate`），由部署运维在启用支付服务时执行。

### 7.2 分阶段实施计划与验收门禁

| 阶段 | 交付范围 | 必须通过的验收门禁与安全测试重点 |
| --- | --- | --- |
| **Phase 0 · 边界与契约加固**（实盘与下单前置） | 1) 修复 `PaymentBinding` 级联删除为 `Restrict` + 软停用；<br>2) 核心 API 管线与 `/pay/*` 路由隔离（真实 4xx/5xx、不落 SPA 兜底）；<br>3) `payment-v4` 内部 HMAC 鉴权 + `Payment:LiveTradingEnabled` 门控 + `PaymentDbContext` 骨架；<br>4) `AppPaymentCredential` 与 HMAC 请求签名/Nonce 防重放中间件；<br>5) `AppPaymentPolicy`（含精确 `ReturnUrls` 与 SSRF 防护库） | - 删除有绑定的应用被拒；解绑已用实例仅软停用，迟到签名回调仍可入库。<br>- 非法参数访问 `/api/payment/*` 返回真实 `400`/`404` JSON，不返回 HTTP 200 或 `index.html`。<br>- 复用 `ClientSecret`、管理 Cookie 或 JWT 调用 `/api/payment/app/*` 一律 `401`。<br>- 单元测试覆盖 HMAC 验签、±300s 过期、Nonce 重放、跨应用访问返 `404`。<br>- SSRF 测试拦截 `127.0.0.1`、`169.254.169.254`、`[::ffff:127.0.0.1]`、302 跳转内网与 DNS Rebinding 模拟。 |
| **Phase 1 · 公共订单内核 + 模式一**（先跑通 1 个沙箱渠道，推荐 Stripe 沙箱或微信/支付宝沙箱） | 1) `PaymentOrder`、`PaymentAttempt`、`PaymentTransaction`、`ChannelEvent`、`CheckoutToken`/`Session`、`WebhookOutbox`、`IdempotencyRecord`；<br>2) `IPaymentChannelAdapter` 与首期 1 个渠道完整下单/查单/关单/验签；<br>3) 模式一建单/查单/sync/close API；<br>4) `/pay/enter` PRG 兑换 + `/pay/checkout` + `/pay/result` 基础页；<br>5) Outbox 异步投递 Worker + 后台对账查单 Worker；<br>6) 管理端新增「应用支付设置」「订单列表」「Webhook 队列」 | - **篡改防御**：浏览器篡改金额/币种/状态/回调参数无法改变订单金额或推进为 `PAID`。<br>- **并发与幂等**：同 `Idempotency-Key` 并发提交只建一单，改参数返 `409`；渠道回调与主动查单并发同时到达仅入账一次、仅发一条 `payment.succeeded`。<br>- **异常收敛**：模拟下单超时(`UNKNOWN`)禁止重复创建渠道单，后台查单收敛；模拟订单过期后收到真实扣款回调，落库 `LATE_PAID` 异常告警且不误履约。<br>- **Token 安全**：`checkoutToken` 兑换一次后失效、URL 经 303 清除；无 CSRF Header 拒绝确认支付。<br>- **Webhook 容错**：应用返回 500/超时时订单仍保持 `PAID`，Outbox 指数退避重试并在恢复 200 后标记 `DELIVERED`；应用轮询始终可读权威状态。<br>- **开关关闭排空**：关停 `payment` 开关后新建单/确认支付被拒，在途单回调、查单、Outbox 投递与只读查询继续完成。 |
| **Phase 2 · 模式二（商品目录 + 双返回路径）+ 其余三渠道** | 1) `PaymentProduct` 管理与版本快照；<br>2) 公开商品页 `/pay/p/{publicId}` 与直达建单；<br>3) `POST /api/payment/app/checkout-sessions`；<br>4) `PaymentTicket` 与 `POST /api/payment/app/tickets/query`；<br>5) 完整实现 `APP_TICKET`（路径 A）与 `CENTER_RESULT`（路径 B 推送等待与超时降级）；<br>6) 补齐 PayPal（含服务端 Capture）、支付宝、微信支付（Native）适配器 | - **开放重定向**：尝试通过商品页 URL 参数或 Session API 注入非白名单 `returnUrl`、`javascript:`、带 `/*` 或 `..` 路径全部被拒（`422`）。<br>- **票据安全**：仅凭泄露的 `payment_ticket` 无应用 HMAC 签名返回 `401`；用应用 B 的签名查应用 A 的票据返回 `404`；票据不可触发任何写操作。<br>- **路径 A 竞态**：模拟渠道回跳早于异步通知到达，确认不会误判 `PAID`，签发票据跳回应用后通过轮询准确收敛至 `PAID`。<br>- **路径 B 降级**：模拟应用 Webhook 宕机，结果页等待超时后清晰提示「支付成功，等待应用确认」并提供安全返回按钮与票据兜底，绝不把 `PAID` 退回未付。<br>- **商品版本不可变**：下单后管理员修改商品价格或下架，已创建订单应付金额与收银台摘要不变。<br>- **全渠道专项**：PayPal `APPROVED` 不履约直至 `CAPTURE.COMPLETED`；Stripe `unpaid` 不履约；支付宝 `TRADE_SUCCESS`→`TRADE_FINISHED` 只履约一次；微信 `payer_total < total` 时仍按 `amount.total` 核对；零小数币种（如 `JPY`）换算精确无误差。 |
| **Phase 3 · 退款、对账与生产实盘评审** | 1) 退款申请、双人复核（生产高风险/商户变更）、事务内可退额度预留与原路退款；<br>2) 每日渠道账单自动对账与差异工作台；<br>3) 争议/拒付记录与告警联动；<br>4) 压测、密钥轮换演练、停付/排空与灾备恢复演练 | - 并发多次部分退款总和绝不超过已确认实收总额；退款超时保留预留额度并查证。<br>- 独立 PostgreSQL 测试库完整演练停付、排空、密钥轮换、死信重放与单渠道小额实盘限量试点。<br>- 通过 `docs/payment-security-plan.md` 第 3 节零占用基线检查（纯核心无支付代码、普通用户冷启动 0 支付请求）。 |

---

## 8. 关键待确认决策与推荐默认值

在进入 Phase 0/1 编码前，建议团队对以下 8 项决策拍板；若无特殊业务诉求，直接采用**推荐默认值**：

| 编号 | 决策项 | 可选方案 | 推荐默认值 | 决策依据 |
| --- | --- | --- | --- | --- |
| D1 | 应用 API 鉴权凭据是否独立于 `Application.ClientSecret` | A. 复用现有 `ClientSecret`；<br>B. 新增独立 `PaymentAppKey` + `PaymentApiSecret` + HMAC 签名 | **B（强制独立 + HMAC 防重放）** | `docs/payment-security-plan.md` 明确禁止复用登录密钥授权资金操作；解耦 OIDC 与支付密钥轮换，消除现有 `BasicAuthorizationHandler` 的明文校验风险 |
| D2 | 模式二直达商品页/收银台是否强制要求 AuthCenter 登录 | A. 强制登录；<br>B. 全部允许访客；<br>C. 按商品配置 `RequireLogin` | **C（默认允许访客，按商品可开关 `RequireLogin`）** | 外部应用的终端买家未必拥有 AuthCenter 账号；模式一与应用发起的模式二由应用传入 `externalUserRef` 关联，直达商品页按需决定是否强登且登录态永不作为付款凭据 |
| D3 | 模式二商品管理权限归属 | A. 首期仅 `platform-admin`；<br>B. 同步开放给普通应用/组织管理员 | **A（首期仅 `platform-admin`）** | 当前所有支付配置与提供商绑定均仅限平台管理员；降低跨组织越权指定商户与价格篡改风险，后续按独立租户收款方案再开放 |
| D4 | 模式二 B（`CENTER_RESULT`）“推送成功后再跳转”的超时降级策略 | A. 无限等待 Webhook 2xx；<br>B. 有界等待（默认 15s），超时提示支付成功并提供安全返回按钮与票据兜底 | **B（默认等待 15s，范围 5–30s，超时优雅降级）** | 绝不能因应用短暂故障把已付款用户卡死，也绝不能回滚 `PAID`；结合后台 Outbox 重试 + 返回携带票据兜底体验最稳健 |
| D5 | 应用未配置 `NotifyUrl` 时是否允许选择模式二 B | A. 允许（退化为展示结果页手动返回）；<br>B. 创建会话/配置商品时直接拒绝（`422`） | **B（要求“推送后再跳转”时强制校验已配 `NotifyUrl`）** | 避免配置疏漏导致线上永远等不到推送；若应用无需推送，应显式选择 `APP_TICKET` 或非等待型结果页 |
| D6 | 支付票据（`payment_ticket`）是单次使用还是 TTL 内可重复轮询 | A. 单次使用（查一次即废，换取 `orderNo`）；<br>B. 短 TTL（10 分钟）内允许配合 HMAC 凭证只读重复轮询，并支持主动撤销 | **B（10 分钟 TTL 内只读重复轮询 + 限流 + 可选主动撤销）** | 与模式二 A“应用用票据轮询支付状态”的业务语义直接匹配，避免应用端在网络抖动时因单次票据失效无法重试；因强制要求应用 HMAC 签名，泄露风险已受控 |
| D7 | 迟到付款（订单已过期/关闭后收到渠道真实扣款通知）的默认处置 | A. 自动复活订单并触发正常 `payment.succeeded`；<br>B. 保留资金事实、打标 `LATE_PAID` 并告警，不自动按正常单履约（通知 `payment.late_paid` / 走退款） | **B（隔离告警、不自动按正常单履约）** | 防止库存已释放、优惠已过期或用户已另下新单时产生双发或资损；待 Phase 3 退款上线后可按应用策略支持自动原路退款 |
| D8 | 支付业务数据存储部署形态 | A. 共用 AuthCenter 主库 `public` schema；<br>B. 独立 PostgreSQL 数据库或独立 `payment` schema + 独立受限 DB 账号 | **B（独立 DB/Schema + 独立最小权限角色）** | 满足 `docs/payment-security-plan.md` 第 3/4 节的物理隔离、独立迁移与零核心启动开销要求；低运维成本场景可用同 PostgreSQL 实例下的独立库与独立账号 |
