# 支付中心独立安全与功能审计报告

> 修复情况见 [payment-audit-fixes.md](./payment-audit-fixes.md)。

- **审计对象**：AuthCenter 支付中心实现（工作目录 `/mnt/d/source_code/many-test/AuthCenter/.agents/worktrees/dsh-d8068a6d-0fce`）
- **审计范围**：核心后端（`Controllers/Payment*.cs`、`Controllers/ApplicationController.cs`、`Controllers/ProviderController.cs`、`Controllers/SystemFeaturesController.cs`、`Services/Payment*.cs`、`Program.cs`、`Handler/`、`Migrations/`）、独立支付服务（`Modules/Payment/`，`payment-v4`）、前端管理与公开收银台（`web/src/views/system/`、`web/src/views/pay/`、`web/src/router/`、`web/src/api/client.ts`）、部署配置（`docker-compose.payment.yaml`、`Dockerfile`）与自动化测试。
- **审计方式**：逐行阅读源码与测试、对照本轮需求及既定安全规划（`docs/payment-modes-plan.md`、`docs/payment-security-plan.md`）核验闭环与边界。

---

## 审计总览

| 严重级别 | 数量 | 本轮需求遗漏 / 阻断缺陷 | 安全 / 后续增强 |
| --- | :---: | :---: | :---: |
| **阻断（Blocker）** | 5 | 4 | 1（含本轮高危边界漏洞） |
| **高危（High）** | 6 | 5 | 1 |
| **中危（Medium）** | 7 | 6 | 1 |
| **低危（Low）** | 2 | 1 | 1 |
| **合计** | **20** | **16** | **4** |

> **总体结论：不建议在当前状态合并上线或接入真实收款。** 支付中心框架和两条主流程的骨架已搭齐，但存在 5 项阻断级问题（PEM 私钥无法保存、微信/支付宝渠道协议必现失败、`/api/pay/*` 绕过功能开关、商品管理页因 `Application.DisplayName == null` 直接崩溃跳 403、核心进程出站 Webhook SSRF 与 `Host` 头投毒）以及 6 项高危资金一致性与会话缺陷。修复阻断与高危项并补齐 `Modules/Payment` 与支付接口测试后，方可进入沙箱联调；在投入实盘资金前，还需补齐应用支付凭据隔离、回跳/通知白名单与异常账务处置。

---

## 一、阻断级发现（Blocker）

### [B-01] `Provider.FromSettings` 拒绝包含空白或换行的 `PrivateKey`，支付宝与微信支付无法保存标准 PEM 私钥
- **性质**：本轮需求缺陷（密钥校验与配置闭环断裂）
- **证据**：
  - `Modules/Payment/Provider.cs:38-41`（`Provider.FromSettings`）
  - 对比 `Modules/Payment/Provider.cs:100-116`（`ReadPrivateKey`）与 `web/src/views/system/payment-provider-form.vue:50`（`inputType`）
- **具体问题**：
  ```csharp
  if (settings.Count != fields.Length || fields.Any(field => !settings.TryGetValue(field, out var value)
      || string.IsNullOrWhiteSpace(value) || value.Length > 8192
      || (field != "PublicKey" && value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))))) return null;
  ```
  校验逻辑只对 `PublicKey` 豁免了空白/控制字符检查，**漏掉了本轮新增的 `PrivateKey`**。标准 PEM 私钥（`-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----`）既包含空格又包含换行符，甚至连单行 `\n` 转义格式也包含 `BEGIN PRIVATE KEY` 中的空格。
- **触发场景**：管理员在支付中心新增或重新配置 Alipay / WeChatPay 实例时，在 `PrivateKey` 多行文本框粘贴 PEM 私钥并点击保存。
- **影响**：独立服务始终返回 HTTP 400（提示“请检查商户标识与验签配置”），支付宝和微信支付无法通过正常 PEM 私钥完成配置，导致这两个渠道的下单与查单功能完全不可用。
- **建议修复**：将豁免条件修改为 `field is not ("PublicKey" or "PrivateKey")`，同时为 `PublicKey`/`PrivateKey` 仅允许正常换行（`\r`/`\n`）和 PEM 空格，拒绝 NUL 等其他控制字符，并在 `Modules/Payment` 中补充 PEM / PKCS#8 Base64 单元测试。

---

### [B-02] 微信支付与支付宝渠道协议存在必现故障（微信 `out_trade_no` 超 32 字符且缺必填头；支付宝时间在 UTC 容器下偏差 8 小时）
- **性质**：本轮需求缺陷（渠道下单/查单闭环断裂）
- **证据**：
  - `Services/PaymentOrderService.cs:36,97,140`（`OrderNo = NewToken("po_")`，`"po_"` + 24 字节转 48 位 Hex = **51 字符**）
  - `Modules/Payment/WeChatPay.cs:64,79`（`CreateAsync`、`QueryAsync` 直接传 `out_trade_no = request.OrderNo`）
  - `Modules/Payment/WeChatPay.cs:102-111`（`Request` 未设置 `Accept: application/json` 与 `User-Agent`）
  - `Modules/Payment/Alipay.cs:49,72`（`CreateAsync`、`QueryAsync` 使用 `DateTime.Now`）与 `docker-compose.payment.yaml`（未设置东八区时区）
- **触发场景**：
  1. 任意订单通过微信支付发起 Native 下单或查单。
  2. 在 Docker 容器（默认 UTC 时区）中通过支付宝发起网页支付或查单。
- **影响**：
  1. 微信支付 API v3 强制要求 `out_trade_no` 长度在 6–32 字节之间且请求必须携带 `Accept: application/json` 和 `User-Agent`，51 字符单号必定返回 `400 PARAM_ERROR`，微信下单/查单 100% 失败。
  2. 支付宝开放平台要求 `timestamp` 为北京时间（UTC+8，误差容忍约 10–15 分钟），UTC 容器中 `DateTime.Now` 慢 8 小时，必定被支付宝拒绝（`isv.invalid-timestamp`）。
- **建议修复**：
  1. 将 `OrderNo` 缩短至 `<= 32` 字符（例如 `"po_"` + 14 字节 Base32/28 位 Hex，或为渠道单独生成 `<= 32` 字符的 `MerchantOrderNo` 并建立映射），并在 `WeChatPay.Request` 补充 `Accept: application/json` 与固定 `User-Agent`。
  2. `Alipay.cs` 显式使用东八区时间（`TimeZoneInfo.ConvertTimeFromUtc(DateTime.UtcNow, TimeZoneInfo.FindSystemTimeZoneById("Asia/Shanghai"))` 或 `DateTimeOffset.UtcNow.ToOffset(TimeSpan.FromHours(8))`），不依赖容器本地时区。

---

### [B-03] 公开接口 `/api/pay/*` 完全未校验支付中心功能开关与安装状态，关闭开关后仍可下单并扣款
- **性质**：本轮需求遗漏 / 安全边界失效
- **证据**：
  - `Controllers/PaymentStoreController.cs:14-159`（未注入 `PaymentModule`，所有 7 个公开端点均未检查 `module.Installed` 与 `PaymentModule.Latest(db)`）
  - 对比 `Controllers/PaymentController.cs:20-25`（`Version`）与 `Controllers/PaymentAppController.cs:24-29`（`Enabled`）
- **触发场景**：平台管理员在「系统管理」关闭支付中心开关（或部署中未启用支付模块，但库内保留历史商品/订单），匿名用户直接访问 `/pay/products`、`POST /api/pay/products/{publicId}/orders` 或 `POST /api/pay/checkout/{token}/pay`。
- **影响**：功能开关对 C 端收银台完全失效。即便管理员紧急关停支付中心，匿名用户仍可继续浏览商品、创建新订单并向 Stripe/PayPal/支付宝/微信发起真实渠道收款请求。
- **建议修复**：在 `PaymentStoreController` 注入 `PaymentModule` 并校验模块已安装且已启用：
  - 关闭时立即对 `GET /products`、`GET /products/{publicId}`、`POST /products/{publicId}/orders`、`POST /checkout/{token}/pay` 返回 `404` 或 `503`（拒绝任何新浏览、新建单和新扣款）。
  - 对于已发起渠道支付的在途订单，仅允许 `GET /checkout/{token}/result` 和 `GET /provider-return/{orderNo}` 按只读收敛策略处理（或在明确收尾策略下处理），绝不允许触发 `CreateAsync`。

---

### [B-04] 支付中心「商品」页签因 `appSchema.displayName` 不允许缺失导致 Zod 解析崩溃，直接踢出管理员至 `/403`
- **性质**：本轮需求缺陷（前端/后端 Schema 不一致，功能阻断）
- **证据**：
  - `web/src/views/system/module-page.vue:59-64,180,193-195`（`appSchema` 定义 `displayName: z.string()`）
  - `Controllers/PaymentController.cs:108-109`（`Apps` 返回 `new { a.Id, a.Name, a.DisplayName, a.ClientId }`）
  - `Models/Application.cs:109`（`public string? DisplayName { get; set; }` 可空）
  - `Program.cs:46`（`DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull` 序列化时直接省略 `null` 属性）
- **触发场景**：系统中存在任意一个未设置 `DisplayName`（数据库为 `NULL`）的应用（新建应用时常见），管理员进入「支付中心 → 商品」页签。
- **影响**：`GET /api/modules/payment/apps` 返回的对象缺少 `displayName` 字段 → `appSchema.array().parse(appData)` 抛出异常 → `catch` 分支执行 `features.clear()` → 触发 `watch` 强制把管理员重定向到 `/403` 并移除侧边栏「支付中心」菜单，商品管理完全打不开。
- **建议修复**：
  1. `appSchema` 改为 `displayName: z.string().nullable().default('')`（`providerSchema.displayName` 等亦建议容错 `default('')`），且后端 `PaymentController.Apps` 建议投影 `DisplayName = a.DisplayName ?? ""`。
  2. `module-page.vue` 的 `catch` 分支不应把所有解析/网络异常等同于功能关闭而执行 `features.clear()`，应仅在 `401/403/404` 或显式版本不匹配时清空功能状态，其他异常展示错误提示与重试按钮。

---

### [B-05] 核心进程出站 Webhook 存在高危 SSRF（无内网/元数据 IP 过滤与 DNS Rebinding 防护）；`PublicBase()` 回退信任 `Host` 头导致回调/通知劫持
- **性质**：安全阻断（SSRF + 回调劫持）
- **证据**：
  - `Services/PaymentOrderService.cs:23-33`（`PublicBase` 未配置 `PublicUrl`/`FrontEndUrl` 时直接拼接 `request.Scheme://request.Host`）
  - `Services/PaymentOrderService.cs:40-48`（`IsPublicUrl` 放行任意 `https://` 主机及所有环境的 `http://localhost` / `http://127.0.0.1` / `http://[::1]`）
  - `Services/PaymentWebhook.cs:19-22,66-74`（`PaymentWebhookDispatcher` 在核心 `AuthCenter` 进程内直接 `HttpClient.SendAsync`，无 `ConnectCallback` IP 校验，未禁用 `UseProxy`）
- **触发场景**：
  1. **SSRF**：任意应用（或泄露的 `ClientId:ClientSecret`）在模式一建单或模式二创建 Session 时，将 `notifyUrl` 设为 `http://127.0.0.1:8080/...`、`https://169.254.169.254/...`、`https://10.0.0.1/...` 或 DNS Rebinding 域名；支付完成后核心进程向内网/云元数据/同网段服务（如 `payment:8080`、Redis、Postgres、宿主机管理端口）发送 POST 请求。
  2. **Host 头投毒**：部署未显式配置 `Modules:Payment:PublicUrl` 和 `ServerStrings:FrontEndUrl` 时，攻击者伪造 `Host: evil.example` 调用 `POST /api/pay/checkout/{token}/pay` 或建单，导致发给渠道的 `returnUrl`（附带明文 `checkoutToken`）和 `notifyUrl` 均指向攻击者站点。
- **影响**：核心认证服务沦为内网 SSRF 跳板；在缺少公网基址配置时，渠道回跳携带的 `checkoutToken` 与异步通知被直接窃取。
- **建议修复**：
  1. 在 `SocketsHttpHandler.ConnectCallback` 中自行解析 DNS 并拦截所有回环、私网（RFC1918/ULA）、链路本地（`169.254.0.0/16` / `fe80::/10`）、CGNAT（`100.64.0.0/10`）、组播与 IPv4-mapped IPv6 地址，直连已校验 IP 并设置 `UseProxy = false`；生产环境禁止 `IsPublicUrl` 放行 `http://localhost` / loopback。
  2. 生产环境下 `PublicBase()` 必须要求显式配置 `Modules:Payment:PublicUrl` 或 `ServerStrings:FrontEndUrl`（且为有效 HTTPS URL，仅开发/本机允许 loopback），禁止从请求 `Host` 头拼装支付回调和回跳地址。

---

## 二、高危级发现（High）

### [H-01] 订单与通知缺少唯一约束与并发控制：可重复建单、终态订单被复活、并发回调查单导致 500 或将 `PAID` 覆写回 `EXPIRED`/`FAILED`
- **性质**：本轮需求缺陷（资金与订单状态一致性）
- **证据**：
  - `Data/AuthCenterDbContext.cs:54` & `Migrations/20261219000400_PaymentOrders.cs:58`：`ix_payment_orders_application_id_app_order_no` 为普通非唯一索引。
  - `Services/PaymentOrderService.cs:171-208`（`PayAsync`）：仅拦截 `Paid` 和 `Cancelled`，**未拦截 `Failed` 与 `Expired`**；无行锁/乐观锁，并发双击会向渠道创建两笔独立会话并覆盖 `ProviderReference`。
  - `Services/PaymentOrderService.cs:231-234`（`SyncOrderAsync`）与 `Services/PaymentOrderPollingService.cs:48-53`（`PollOnceAsync`）：EF Core 实体无并发令牌（`RowVersion`），更新状态无 `WHERE status != 'PAID'` 条件。
  - `Services/PaymentOrderService.cs:248-266`（`MarkPaidAsync`）与 `Controllers/PaymentController.cs:284`：`PaymentNotification.OrderNo` 有唯一索引，但并发 `Notify` 与 `SyncOrderAsync` 同时执行 `MarkPaidAsync` 时，先查 `AnyAsync == false` 再并发插入会抛 `ix_payment_notifications_order_no` 唯一冲突，而 `Notify` 仅捕获了 `ix_payment_events_channel_merchant_event_id`。
- **触发场景**：
  1. 应用并发重试相同 `appOrderNo` → 创建两条 `PaymentOrder`。
  2. 后台轮询加载 `PAYING` 订单查单期间，渠道 Webhook 将订单置为 `PAID`；轮询查单返回旧状态或 24h 到期，`SaveChangesAsync` 把数据库里的 `PAID` 覆写回 `EXPIRED` 或 `FAILED`。
  3. 订单已 `EXPIRED`/`FAILED`，但调用方再次通过 `CreateAppOrder` 拿到新 token 或原 token 未过期，调用 `POST /pay` → **复活已失败/过期订单并再次调渠道下单**。
  4. 渠道 Webhook 与主动查单同时确认 `PAID` → 触发 `ix_payment_notifications_order_no` 冲突，Webhook 返回 500 导致渠道反复重试且 `PaymentEvent` 丢失。
- **影响**：重复扣款、已支付订单被回退成过期/失败、Webhook 确认异常。
- **建议修复**：
  1. 为 `payment_orders(application_id, app_order_no)` 增加**部分唯一索引**（`WHERE app_order_no IS NOT NULL`）；为 `PaymentOrder` 增加 PostgreSQL `xmin` 乐观并发令牌或使用条件 SQL 更新（`ExecuteUpdateAsync` 带状态前置条件）。
  2. `PayAsync` 明确拒绝 `Failed`、`Expired`、`Cancelled`（返回 `409`）；同一订单仅允许一次渠道发起（或使用独立 `PaymentAttempt` 表 + 未决唯一约束）。
  3. `MarkPaidAsync` 使用幂等插入（`ON CONFLICT (order_no) DO NOTHING`）写入 `PaymentNotification`，并保证已 `PAID` 状态绝不可被任意非 `PAID` 状态覆盖。

---

### [H-02] 金额/币种校验对 `null` 放行、迟到回调静默翻转为 `PAID`、微信响应验签 Fail-Open 且 `REFUND` 误判为 `PAID`
- **性质**：本轮需求缺陷（资金核对安全）
- **证据**：
  - `Controllers/PaymentController.cs:276-277`：`var amountOk = notice.AmountMinor == null || notice.AmountMinor == order.AmountMinor;`、`var currencyOk = string.IsNullOrEmpty(notice.Currency) || ...`
  - `Services/PaymentOrderService.cs:224-225`：`if (result.AmountMinor != null && ...)`、`if (!string.IsNullOrEmpty(result.Currency) && ...)`
  - `Services/PaymentOrderService.cs:239`：`MarkPaidAsync` 仅判断 `if (order.Status == Paid)`，未阻止 `EXPIRED`/`FAILED`/`CANCELLED` 翻转为 `PAID`。
  - `Modules/Payment/WeChatPay.cs:113-121`：`if (!response.Headers.TryGetValues("Wechatpay-Signature", out var signatures)) return;`（缺失签名头直接放行，且不核对 `Wechatpay-Serial == keyId`）；`WeChatPay.cs:87` 将 `tradeState == "REFUND"` 映射为 `"PAID"`。
  - `Modules/Payment/Alipay.cs:78-91`：`QueryAsync` 未校验支付宝返回的 `sign` 签名。
- **触发场景**：
  1. 渠道通知/查单载荷中金额解析失败返回 `null`（或缺失币种）时，直接跳过金额与币种校验并将订单置为 `PAID`。
  2. 订单超时 24h 已标记 `EXPIRED`（应用已释放库存/取消业务），迟到付款通知到达后直接静默改为 `PAID` 并推送 `payment.succeeded`。
  3. 微信查询接口返回已退款订单（`trade_state = REFUND`），系统误判为 `PAID` 触发履约。
- **影响**：低价/错币种欺诈风险、过期订单误发货、已退款订单误履约、响应篡改无法被拦截。
- **建议修复**：
  1. 确认 `PAID` 时**强制要求** `AmountMinor != null && AmountMinor == order.AmountMinor` 且 `!string.IsNullOrEmpty(Currency) && Currency.Equals(order.Currency, OrdinalIgnoreCase)`；不匹配时记录 `Warning/Error` 日志并标为异常事件，绝不静默放行。
  2. 订单已为 `EXPIRED`/`FAILED`/`CANCELLED` 时收到实收通知，记录 `PaymentEvent` 与异常标记告警，**不要静默翻为正常 `PAID` 触发普通履约**。
  3. `WeChatPay.VerifyResponse` 改为 Fail-Closed（必须存在 `Wechatpay-Signature`、`Wechatpay-Serial == keyId`、`Wechatpay-Timestamp`、`Wechatpay-Nonce` 且验签通过）；`trade_state == "REFUND"` 不应映射为可触发新履约的 `PAID`；`Alipay.QueryAsync` 补全对 `alipay_trade_query_response` 原文的 RSA2 验签。

---

### [H-03] `APP_TICKET` 每次轮询 `/result` 都会覆写 `TicketHash` 致查票 404；`/result` 不校验 `CheckoutTokenExpiresAt`；重试建单作废在途 `CheckoutToken`
- **性质**：本轮需求缺陷（模式二票据闭环与幂等缺陷）
- **证据**：
  - `Controllers/PaymentStoreController.cs:95-110`（`Result` 每次命中 `PAID + APP_TICKET` 都调用 `CreateTicketAsync` 且未校验 `CheckoutTokenExpiresAt`）
  - `Services/PaymentOrderService.cs:270-277`（`CreateTicketAsync` 直接覆写 `order.TicketHash`）
  - `web/src/views/pay/checkout.vue:46-55`（先调 `/result` 拿完一次 `ticket_1` 却忽略 `redirectUrl`，跳到 `/pay/result` 再调 `/result` 覆写为 `ticket_2`）
  - `Services/PaymentOrderService.cs:88-93` & `Controllers/PaymentAppController.cs:40-41`（幂等重试 `CreateAppOrder` 会清空并重发新 `CheckoutToken`）
- **触发场景**：
  1. 扫码支付时 `/pay/checkout` 轮询命中 `PAID` → 后端签发 `ticket_1`；前端跳转 `/pay/result` 再查 → 覆盖为 `ticket_2`；若用户多开标签页、按返回键或前一次请求并发到达，新签发的 `ticket_3` 立刻作废已带回应用的 `ticket_2`，应用调 `POST /api/payment/app/tickets/query` 返回 `404`。
  2. 过期数日的旧 `checkoutToken` 仍可调用 `GET /api/pay/checkout/{token}/result` 无限次生成有效 10 分钟的 `payment_ticket`。
  3. 用户已跳转第三方渠道支付（回调 URL 带着旧 `token`），应用因超时重试同一 `appOrderNo` 的 `POST /api/payment/app/orders` → 旧 `CheckoutTokenHash` 被覆盖 → 用户支付完成后回跳 `/api/pay/provider-return/{orderNo}?token=旧token` 直接 **404**。
- **影响**：模式二 A 票据回跳在并发/多标签/重试场景偶发 404；过期会话令牌仍具备永久签票能力；模式一幂等重试破坏正在支付的用户会话。
- **建议修复**：
  1. 将票据拆分为独立表 `payment_tickets(ticket_hash, order_no, application_id, expires_at)` 支持同一订单存在多张短期只读票据（避免后签发覆盖前一张），或采用专用端点显式签发、并限制仅在有效结算窗口内签发。
  2. `GET /api/pay/checkout/{token}/result` 应对未支付且 `CheckoutTokenExpiresAt < now` 的请求返回 `410`，并对已支付订单限定结果查看与签票窗口（例如 `PaidAt + 30min` 内），不无限期签发新票据。
  3. `CreateAppOrder` 幂等命中已有 `PAYING`/`PAID` 订单时，不应销毁正在使用的 `CheckoutTokenHash`（或拆分为独立 `checkout_tokens` 表支持旧 token 在 TTL 内继续完成 `provider-return`）。

---

### [H-04] 后台轮询漏掉未发起渠道支付的 `PENDING` 订单（永不过期）；渠道 503/超时被误判为 24h 过期；PayPal 未回跳订单永不 Capture
- **性质**：本轮需求遗漏（未支付订单后台定时查单与 24h 过期逻辑缺陷）
- **证据**：
  - `Services/PaymentOrderPollingService.cs:35-55`（`PollOnceAsync`）
  - `Services/PaymentOrderService.cs:212-235`（`SyncOrderAsync` 返回 `bool` 无法区分“确认未支付”与“503/网络超时”）
  - `Modules/Payment/PayPal.cs:110-169`（`QueryAsync` 对已批准 `APPROVED` 返回 `PENDING`，仅 `ConfirmAsync` 执行 `/capture`）
- **触发场景**：
  1. 用户打开收银台或应用创建订单后未点击支付（`ProviderReference == null`），24 小时乃至数月后该订单永远处于 `PENDING`，管理后台与应用查单均看不到 `EXPIRED`。
  2. 独立支付服务暂时离线或上游网络抖动返回 503，恰好有一笔刚满 24 小时的在途订单被轮询：`SyncOrderAsync` 返回 `false` → 第 50 行直接执行 `order.Status = Expired`（即使买家已在渠道成功付款）。
  3. 买家在 PayPal 点击同意支付后关闭浏览器未回跳 `/provider-return`：后台轮询以 `confirm: false` 调用 `SyncOrderAsync`，PayPal 订单停留在 `APPROVED` 直到 24h 过期。
- **影响**：大量僵尸 `PENDING` 订单永不收敛；短暂故障导致已付款订单被误标过期；PayPal 掉单率高。
- **建议修复**：
  1. 在 `PaymentOrderPollingService` 中增加单独的过期清理查询：对 `Status == PENDING && ProviderReference == null && CreatedAt < now - maxAgeHours`（或 `CheckoutTokenExpiresAt` 过期且未发起支付）批量标记为 `EXPIRED`。
  2. `SyncOrderAsync` 返回明确枚举（`Paid` / `Pending` / `TerminalFailed` / `Unavailable`），仅在渠道明确返回未支付（非 `Unavailable`）且超 24h 时才置为 `EXPIRED`。
  3. 对 PayPal 查单返回 `APPROVED` 时，在 `QueryAsync` 返回可确认状态或由后台轮询按幂等 `PayPal-Request-Id` 触发一次 `ConfirmAsync` 完成扣款收敛（同时确认订单未过期）。

---

### [H-05] `/api/payment/app/*` 与 `/api/pay/*` 未绕过 Session 中间件致 Redis 膨胀；公开查单无冷却/限流致渠道 API 放大；`result.vue` 终态/异常死循环轮询
- **性质**：本轮需求缺陷 / 可用性安全（DoS 与资源耗尽）
- **证据**：
  - `Program.cs:170-177`（`UseWhen` 仅排除 `/api/modules/payment/notify`，未排除 `/api/payment/app` 与 `/api/pay`）
  - `Services/SessionInitializationMiddleware.cs:8-14`（为每个无 Cookie 请求初始化 30 天 Redis Session 并下发 `Set-Cookie`）
  - `Controllers/PaymentStoreController.cs:35-137`、`Controllers/PaymentAppController.cs:34-102`（均无 `[EnableRateLimiting]`；`Checkout`/`Result`/`ProviderReturn`/`Order`/`Ticket` 每次请求无冷却直接调 `SyncOrderAsync`）
  - `Modules/Payment/PayPal.cs:111,171`（每次 `QueryAsync` 都重新请求 `/v1/oauth2/token`，无 Token 缓存）
  - `web/src/views/pay/result.vue:33-57`（仅当 `data.paid && data.redirectUrl` 时才调用 `stopPolling()`）
  - `web/src/api/client.ts:62-68`（公开 `/pay/*` 页面若同浏览器已登录管理员，仍附带管理员 `Authorization` 头，触发后端每次查 Redis + Postgres）
- **触发场景**：
  1. 高频服务端调用 `/api/payment/app/*` 或匿名脚本刷 `/api/pay/products` → 每次都在 Redis 写入 30 天 Session，迅速耗尽 Redis 内存。
  2. 匿名用户持有一个有效 `checkoutToken` 并发刷 `GET /api/pay/checkout/{token}/result`，或前端处于无 `returnUrl` 已支付/失败/404 页面 → `result.vue` 每 2 秒死循环轮询，404 时每 2 秒弹出错误 Toast，且在支付中状态把每次请求直接放大成对上游支付渠道的出站 API 请求（PayPal 为 2 倍放大）。
- **影响**：Redis 内存耗尽影响整个 AuthCenter 登录服务；商户上游渠道 API 触发限流/封禁；前端用户卡在无限错误弹窗中。
- **建议修复**：
  1. `Program.cs` 的 `UseWhen` 同时排除 `/api/payment/app` 与 `/api/pay`，禁止为无状态应用 API 与公开支付 API 初始化浏览器 Session 和认证中间件；前端 `client.ts` 对 `/pay/` 路径不附加管理端 `Authorization` 头。
  2. 为 `/api/pay/*` 与 `/api/payment/app/*` 增加 IP/应用级限流与请求体大小限制；在 `SyncOrderAsync` 中增加按 `OrderNo` 的单飞锁与最短冷却间隔（如 3–5 秒），缓存 PayPal OAuth `access_token`（按 `expires_in` 提前刷新）。
  3. 修复 `result.vue`：当 `failed`、状态为 `FAILED/EXPIRED/CANCELLED`，或 `data.paid && !data.notificationPending && !data.redirectUrl` 时立即 `stopPolling()`，并增加最大轮询时长上限。

---

### [H-06] 解绑/删除应用硬删 `PaymentBindings` 破坏在途回调；`returnUrl` 无应用白名单存在开放重定向；`checkoutToken` 暴露于 URL；应用鉴权复用明文 `ClientSecret` 且返回 HTTP 400
- **性质**：安全/后续增强（其中前两项影响本轮生产边界）
- **证据**：
  - `Data/AuthCenterDbContext.cs:48-49`（`PaymentBinding -> Application` 配置 `DeleteBehavior.Cascade`）
  - `Controllers/ApplicationController.cs:179-184,209-214`（解绑直接 `RemoveRange`，删应用直接 `ExecuteDeleteAsync`）
  - `Services/PaymentOrderService.cs:40-48,75,115`（`returnUrl` 仅校验 `IsPublicUrl`，不核对应用已登记的回调域名白名单）
  - `Services/PaymentOrderService.cs:35,198` & `Controllers/PaymentStoreController.cs:129-137`（`checkoutToken` 长期暴露在 `/pay/checkout?token=`、`/pay/result?token=`、`/api/pay/provider-return/{orderNo}?token=` URL 中，无 `Referrer-Policy: no-referrer` 与 `Cache-Control: no-store`）
  - `Handler/BasicAuthorizationHandler.cs:64,101`（明文 SQL `app.ClientSecret == clientSecret` 非常量时间比对；鉴权失败返回 HTTP 400 而非 401 且未设 `Content-Type: application/json`）
- **触发场景**：
  1. 存在在途订单时解绑支付提供商或删除应用 → `PaymentBinding` 被硬删 → 渠道稍后推送的已付款签名回调命中 `/notify/{channel}/{callbackId}` 返回 **404**，资金通知永久丢失。
  2. 模式一/二调用方传入指向任意域名的 `returnUrl`（例如因业务侧参数注入），支付中心会携带 `payment_ticket` 或 `payment_order` 自动重定向过去。
  3. 浏览器从支付页外跳至渠道或第三方资源时，`checkoutToken` 经由 `Referer`、访问日志与浏览器历史泄露。
- **影响**：在途资金回调丢单；开放重定向与票据泄露；认证凭据与资金凭据权限域未隔离。
- **建议修复**：
  1. 将 `PaymentBinding -> Application` 外键改为 `Restrict`，存在在途订单或历史绑定时禁止硬删应用；解绑改为软停用（阻止新建单，但保留 `CallbackId` 继续接收迟到回调）。
  2. 为应用增加支付专用 `PaymentReturnUrls` / `PaymentNotifyUrl` 精确白名单校验；对 `/pay/*` 与 `/api/pay/*` 增加 `Cache-Control: no-store` 与 `Referrer-Policy: no-referrer`，后续演进为 PRG 单次兑换受限 Cookie 会话（见 `docs/payment-modes-plan.md` 3.3）。
  3. `BasicAuthorizationHandler` 改为按 `ClientId` 查询后常量时间比对（并在支付专用认证中返回标准 `401`）；实盘前按规划迁移至独立支付凭据 + HMAC 签名防重放。

---

## 三、中危级发现（Medium）

### [M-01] 模式二直达商品页的订单查询（`OrderView`）与 Webhook 载荷缺少 `productPublicId` 与 `transactionId`
- **性质**：本轮需求遗漏（模式二业务履约闭环不完整）
- **证据**：
  - `Controllers/PaymentAppController.cs:104-110`（`OrderView` 仅含 `orderNo/appOrderNo/status/amountMinor/currency/subject/providerId/paidAt/returnMode/state`）
  - `Services/PaymentOrderService.cs:253-259`（Webhook 载荷同样缺少 `productPublicId`、`transactionId`，且连 `state` 也未包含）
- **触发场景**：用户直接访问 `/pay/products` 购买某商品（无应用侧预建的 `appOrderNo` 和 `state`），应用通过 `APP_TICKET` 查询或 `CENTER_RESULT` Webhook 接收结果。
- **影响**：应用只能拿到可变动的商品显示名 `subject`，无法拿到稳定唯一的 `productPublicId`（`prod_...`），难以准确识别 SKU 发放权益；同时也无法记录渠道 `transactionId` 用于对账。
- **建议修复**：在 `PaymentOrder` 上冗余保存 `ProductPublicId`（或联查 `PaymentProduct.PublicId`），在 `OrderView` 和 Webhook 载荷中补充 `productId`（即 `PublicId`）、`transactionId`、`providerChannel` 和 `state`。

---

### [M-02] 渠道适配边界瑕疵：Stripe `SecretKey` 与 `LiveMode` 不校验一致且缺异步支付事件、PayPal `PAYER_ACTION_REQUIRED` 误判失败、支付宝无沙箱且不拒非 CNY、`MinorAmount` 静默截断小数
- **性质**：本轮需求缺陷（渠道适配准确性）
- **证据**：
  - `Modules/Payment/Provider.cs:42-43`：Stripe 仅校验 `WebhookSecret` 以 `whsec_` 开头，未校验 `SecretKey` 前缀（`sk_live_`/`rk_live_` vs `sk_test_`/`rk_test_`）与 `LiveMode` 一致。
  - `Modules/Payment/Stripe.cs:37`：未将 `checkout.session.async_payment_succeeded` 视为 `paid = true`；`CreateAsync` 未设置 `payment_intent_data[metadata][orderNo]`，导致 `payment_intent.succeeded`/`charge.succeeded` 无法通过 `reference` 关联订单。
  - `Modules/Payment/PayPal.cs:120`：将 `PAYER_ACTION_REQUIRED` 映射为 `"FAILED"`（PayPal 中该状态表示需 3DS 或重新选择资金来源，非终态失败）。
  - `Modules/Payment/Alipay.cs:12,32,37-62`：网关硬编码生产地址 `openapi.alipay.com` 无沙箱开关；`CreateAsync` 忽略 `request.Currency`，若以非 `CNY` 币种下单仍按人民币提交，回调又固定写死 `CNY` 导致币种不符。
  - `Modules/Payment/Provider.cs:146-153`：`MinorAmount` 使用 `NumberStyles.Number`（允许负号与千分位）且用 `decimal.Truncate(major)` 静默截断多余小数位。
- **建议修复**：
  - Stripe 校验 `SecretKey` 与 `LiveMode` 匹配，补充 `checkout.session.async_payment_succeeded` 判定及 `payment_intent_data[metadata][orderNo]`。
  - PayPal 将 `PAYER_ACTION_REQUIRED` 保持为 `"PENDING"`。
  - Alipay 支持 `Environment`（Sandbox/Live）并在 `CreateAsync` 显式校验 `Currency == "CNY"`。
  - `MinorAmount` 使用 `NumberStyles.AllowDecimalPoint` 校验非负、且 `major == decimal.Truncate(major)`（拒绝非法小数精度）。

---

### [M-03] 内部 HTTP 超时倒挂（核心 9s < 支付服务 10–20s）；`GlobalExceptionHandler` 与模型校验对支付 API 返回 HTTP 200 并泄露异常文本；部分字段缺长度/空值校验致 500
- **性质**：本轮需求缺陷（服务契约与错误处理）
- **证据**：
  - `Services/PaymentModule.cs:99-101`（核心 `client.Timeout = 9s`）vs `Modules/Payment/Stripe.cs:10`（12s）、`Alipay.cs:10`（12s）、`WeChatPay.cs:10`（12s）、`PayPal.cs:10`（10s × 两次串行调用 = 20s）。
  - `Handler/GlobalExceptionHandler.cs:9`（返回 HTTP 200 + 原始 `exception.Message`）与 `Program.cs:40-44`（`InvalidModelStateResponseFactory` 返回 HTTP 200）。
  - `Services/PaymentOrderService.cs:73`（`description.Length > 1000` 未防 `null`）、`Services/PaymentOrderService.cs:108-145`（`CreateProductOrder` 未校验 `appOrderNo.Length <= 128` 与 `state.Length <= 256`）。
  - `Program.cs:197`（`MapFallbackToFile("index.html")` 会吞掉未匹配的 `/api/payment/*` 路径返回 200 HTML）。
- **触发场景**：上游渠道响应耗时 10 秒时核心提前超时报 503，但支付服务仍完成渠道建单或 PayPal Capture 导致账单割裂；应用传入 300 字符 `state` 触发 PostgreSQL 长度超限异常，经 `GlobalExceptionHandler` 以 HTTP 200 暴露数据库错误细节。
- **建议修复**：核心调用支付服务的超时应略大于支付服务上游超时（例如上游 8s、核心 12s，并传递 `CancellationToken`）；支付控制器配置独立异常/模型校验过滤器返回真实 400/422/500 且脱敏错误信息；为 `description`、`appOrderNo`、`state` 补全空值与长度校验；为 `/api/{**slug}` 增加显式 404 兜底。

---

### [M-04] 前端交互与边界缺陷：收银台回退陷入死循环、页签切换不同步 URL、支付服务离线时无法编辑已绑定应用
- **性质**：本轮需求缺陷（前端路由/状态与用户体验）
- **证据**：
  - `web/src/views/pay/checkout.vue:130-141`：订单已有 `redirectUrl` 时，打开 `/pay/checkout?token=...` 立即 `window.location.href = current.redirectUrl`；用户从第三方渠道点击浏览器「返回」立刻被再次跳回渠道，形成死循环。同时第 217 行在模式一订单页也展示「返回商品列表」按钮，泄露其他应用的公开商品。
  - `web/src/views/system/module-page.vue:113-115,417`：`<NTabs v-model:value="tab">` 切换页签不会更新路由地址，侧边栏子菜单高亮与当前页签脱节，刷新后回到旧页签。
  - `Controllers/ApplicationController.cs:34-40,113-118` 与 `web/src/views/managements/application/edit-application.vue:88,377`：当支付开关开启但支付容器暂时离线时，`GetApplication` 仍下发 `PaymentVersion` 和 `Payment` 类型的 `ProviderItems`，前端下拉隐藏支付提供商导致显示原始数字 ID，且管理员修改应用的**非支付字段**（如回调地址、名称）提交时被 `payment.ReadyAsync()` 阻断，无法保存。
  - `Modules/Payment/Stripe.cs:55`、`PayPal.cs:90`：`cancel_url` 直接复用 `returnUrl`（指向 `/provider-return`），用户点取消后跳到结果页显示“等待支付结果”并无限轮询，无法回到收银台重选方式。
- **建议修复**：
  - `checkout.vue` 当 `redirectUrl` 已存在时提供显式「继续前往支付」按钮而非无条件返回即重定向，模式一隐藏「返回商品列表」入口。
  - `module-page.vue` 切换 `NTabs` 时同步 `router.replace('/payment/' + nextTab)`。
  - `ApplicationController.Save` 仅在实际变更了支付绑定集合（相对数据库现有绑定发生增删）时才校验 `payment.ReadyAsync()`，允许支付服务离线期间正常维护应用其他配置。
  - 为 Stripe/PayPal 区分 `cancel_url`（返回 `/pay/checkout?token=...&cancelled=1`）。

---

### [M-05] 关联删除缺失引用保护、商品写操作缺开关版本乐观锁、`payment_orders` 缺查询/轮询索引
- **性质**：本轮需求遗漏（数据一致性与性能）
- **证据**：
  - `Controllers/PaymentController.cs:95-102`（`Delete` 提供商仅查 `PaymentBindings`，未查 `PaymentProducts.ProviderIds` 与在途 `PaymentOrders`）。
  - `Controllers/PaymentController.cs:175-180`（`DeleteProduct` 直接硬删商品，未检查是否存在引用该 `ProductId` 的待选渠道 `PENDING` 订单）。
  - `Controllers/PaymentController.cs:135-180`（商品增删改仅在入口校验 `Version != null`，未像提供商保存那样在落库前复核 `Version` 一致）。
  - `Migrations/20261219000400_PaymentOrders.cs:56-59`：`payment_orders` 缺少 `(status, updated_at)` 和 `(created_at DESC)` 索引；`PaymentController.Orders` 搜索用 `Contains` 在 PostgreSQL 上区分大小写且全表扫描。
- **建议修复**：删除提供商前检查商品引用；存在未结订单的商品改为下架（`Enabled = false`）或禁止删除；为 `payment_orders` 补充 `(status, updated_at)` 与 `(created_at DESC)` 索引；管理员搜索改用 `EF.Functions.ILike`。

---

### [M-06] Webhook 投递窗口过短且无告警/重放机制；多副本下定时轮询与 Webhook 投递存在并发重复；退款/争议边界未显式处理
- **性质**：安全/后续增强（可观测性与运维可靠性）
- **证据**：
  - `Services/PaymentWebhook.cs:37-93`：最多重试 5 次，退避为 `5s/10s/15s/20s/25s`（总计仅 **75 秒**），应用发布重启 2 分钟即永久丢弃；耗尽后无日志告警、无管理端查看状态与手动重放功能；多实例部署下同时读取同一批 `due` 通知且无行锁（`FOR UPDATE SKIP LOCKED`）会重复推送；内存 `PaymentWebhookQueue` 仅唤醒本实例。
  - `Services/PaymentOrderPollingService.cs:35-55`：多实例同时拉取相同 20 条订单并发查单；单批串行循环中 20 条超时订单可阻塞 180 秒。
  - `Services/PaymentOrderService.cs`、`Services/PaymentModule.cs`、`Controllers/PaymentController.cs`、`Modules/Payment/`：关键失败路径（验签失败、金额不符、渠道 503/超时、Webhook 死信）几乎零结构化日志。
  - 退款与争议：`docs/payment-module.md` 未明确标注本版本不支持退款/争议/关单接口，而渠道回调中已放行 `charge.refunded` / `PAYMENT.CAPTURE.REFUNDED` / `TRADE_CLOSED` 等事件仅落 `PaymentEvents` 却无告警提示。
- **建议修复**：
  - 拉长 Webhook 指数退避周期（如 10 次覆盖 2–4 小时），增加死信日志与管理端投递记录/重放入口；多副本下使用数据库行锁或分布式锁认领任务。
  - 在验签失败、金额/币种不符、迟到付款、上游 503/超时和死信处补充结构化脱敏日志与监控指标。
  - 在 `docs/payment-module.md` 明确标注“本版本暂不支持退款/争议/关单操作，退款需在渠道商户后台人工处理”，并对收到的退款/争议事件打告警日志。

---

### [M-07] 自动化测试存在大面积盲区，导致多处阻断级缺陷未被发现
- **性质**：本轮需求遗漏（测试覆盖）
- **证据**：
  - `Modules/Payment/`：**0 个测试**（未测 `Provider.FromSettings`、`Stripe`、`PayPal`、`Alipay`、`WeChatPay` 任一方法）。
  - `tests/AuthCenter.Tests/PaymentModuleTests.cs`、`PaymentOrderTests.cs`：
    - 未测试 `PaymentAppController`（Basic 鉴权、模式一/二 HTTP 接口、错误码）。
    - 未测试 `PaymentStoreController`（开关关闭拦截、过期 410、`APP_TICKET`/`CENTER_RESULT` 分支、`ProviderReturn`）。
    - 未测试 `PaymentOrderPollingService`（定时查单、24h 过期、未发起支付订单、关闭开关不轮询）。
    - 未测试 `PaymentWebhookDispatcher`（HMAC 签名格式与验签、重试与死信）。
    - 未测试 `PaymentController.Notify` 关联订单后触发 `MarkPaidAsync`、金额/币种不符拒绝、重复/乱序/迟到回调。
    - 未测试 `PaymentController.Orders` 分页/筛选/搜索与 `Products` CRUD。
  - `web/scripts/interaction.test.mjs`：未测试 `/payment/orders` 页签、非 Stripe 提供商表单（含 `PrivateKey`/`MerchantSerialNo`）、`appSchema` 含 `displayName: null`、以及 `PayResult` 自动跳转与终态停止轮询。
- **建议修复**：为 `Modules/Payment` 新增独立测试工程覆盖四渠道配置校验/签名/验签/下单/查单；在 `AuthCenter.Tests` 补齐上述控制器、轮询与 Webhook 集成测试；在 `interaction.test.mjs` 补齐订单页签、多渠道表单与结果页测试。

---

## 四、低危级发现（Low）

### [L-01] 部署配置与中英文文档未完全同步
- **性质**：本轮需求遗漏（部署与文档一致性）
- **证据**：
  - `README_en.md`：未同步支付中心任何说明（仅中文 `README.md` 新增了一行简介）。
  - `Modules/Payment/README.md:14,29`：`verify` 返回结构仍写成旧版 `{eventId, eventType, transactionId, merchant}`，遗漏了 `v4` 实际返回并依赖的 `reference`、`amountMinor`、`currency`、`paid`；第 14 行未说明 `PrivateKey` 格式。
  - `docker-compose.payment.yaml`：`payment` 服务缺少 `restart: always`（或 `unless-stopped`）、`healthcheck` 和 `logging` 大小限制，且未显式说明时区配置。
  - `Modules/Payment/PayPal.cs:86`：`brand_name = "HuiPass"` 硬编码，未随配置可调。
- **建议修复**：同步更新 `README_en.md` 与 `Modules/Payment/README.md`；在 `docker-compose.payment.yaml` 补充 `restart`、`healthcheck` 与 `logging` 配置。

---

### [L-02] 内部服务调用无共享鉴权、前端跳转缺协议白名单、`qrcode` 打包进公共 `vendor` 与旧环境变量配置状态不一致
- **性质**：安全/后续增强（纵深防御与细节优化）
- **证据**：
  - `Modules/Payment/Program.cs:36-148`：核心与支付服务间无内部共享密钥/签名校验；非 Docker 本机部署监听 `127.0.0.1` 时，同机任意低权限进程可直接调用 `/configure`（DataProtection 密封预言机）或 `/create`/`/confirm`。
  - `web/src/views/pay/checkout.vue:70` & `web/src/views/pay/result.vue:43`：直接 `window.location.href = url`，未防御性校验 `^https?://` 协议。
  - `web/vite.config.ts:46-66`：`qrcode` 被归入通用 `vendor` chunk，未按需拆分在支付页面 chunk 内。
  - `Controllers/PaymentController.cs:40-50` vs `Services/PaymentOrderService.cs:160`：未迁移的旧环境变量提供商在列表页显示「已配置」，但创建商品/下单时 `ResolveProvider` 因 `PaymentSettings` 为空会报错「支付提供商未配置」。
- **建议修复**：为内部 `payment-v4` 请求增加短生命周期 HMAC/共享内部密钥头；前端跳转前校验 `https?://`；将 `qrcode` 从公共 `vendor` 排除使其仅随 `checkout.vue` 懒加载；统一旧环境变量提供商的 `configured` 展示与校验口径。

---

## 五、优先修复路线建议

1. **立即修复（解除本轮功能阻断与高危漏洞）**：`B-01` → `B-02` → `B-03` → `B-04` → `B-05` → `H-01` → `H-02` → `H-03` → `H-04` → `H-05`。
2. **本轮收尾（补齐需求细节与回归保障）**：`M-01` → `M-02` → `M-03` → `M-04` → `M-05` → `M-07` → `L-01`。
3. **上线真实资金前（安全加固，可对照 `docs/payment-modes-plan.md` 实施）**：`H-06`（软解绑、`PaymentReturnUrls` 白名单、独立支付 API 凭据与 HMAC 防重放、PRG 会话去 URL Token）、`M-06`（Webhook 退避与重放、多副本锁、结构化日志与告警、明确退款边界）、`L-02`。
