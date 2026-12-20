# AuthCenter 支付模块最终代码审查报告

- **审查对象**：AuthCenter 工作目录 `/mnt/d/source_code/many-test/AuthCenter/.agents/worktrees/dsh-d8068a6d-0fce`（“修复并精简支付模块”最新一轮重构后的真实代码状态）
- **历史基线**：[payment-audit.md](./payment-audit.md)、[payment-audit-fixes.md](./payment-audit-fixes.md)、[payment-audit-round2.md](./payment-audit-round2.md)、[payment-audit-round2-fixes.md](./payment-audit-round2-fixes.md)
- **审查方式**：逐行审读核心后端（`Program.cs`、`Controllers/Payment*.cs`、`Controllers/ApplicationController.cs`、`Controllers/ProviderController.cs`、`Controllers/SystemFeaturesController.cs`、`Services/Payment*.cs`、`Handler/`、`Models/`、`Data/`）、迁移与快照（`001`–`006` 与 `AuthCenterDbContextModelSnapshot.cs`）、独立支付服务（`Modules/Payment/`）、部署配置（`docker-compose*.yaml`、`Modules/Payment/Dockerfile`）、前端管理与公开收银台（`web/src/views/system/`、`web/src/views/pay/`、`web/src/router/`、`web/src/api/client.ts`、`web/src/views/managements/`）、自动化测试与文档。未修改源码，未执行提交。

---

## 一、核心结论与上线判定

> **总体结论：本轮精简重构在核心入账原子性（`MarkPaidAsync`）、多渠道协议修复（Stripe 异步支付、PayPal 仅 `APPROVED` Capture 与金额/状态核对、Dockerfile `HEALTHCHECK`、限流前置、`ProviderRedirectUrl` 改 `text`）和订单管理契约上取得了实质进步；但最新一轮重构同时引入了 2 项阻断级（Blocker）回归与 4 项高危级（High）回归/新缺陷，且测试盲区未消除。当前状态仍不建议直接合并上线或接入真实资金。**

### 发现统计总览

| 严重级别 | 数量 | 本轮重构引入的回归 | 新发现 | 旧问题仍未修复 | 仅优化建议 |
| --- | :---: | :---: | :---: | :---: | :---: |
| **Blocker（阻断）** | 2 | 2 | 0 | 0 | 0 |
| **High（高危）** | 5 | 3（含 1 项叠加旧问题） | 1 | 1 | 0 |
| **Medium（中危）** | 6 | 1 | 2（含 1 项迁移细节） | 3 | 0 |
| **Low（低危）** | 5 | 1 | 0 | 2 | 2 |
| **合计** | **18** | **7** | **3** | **6** | **2** |

### 八大审查维度速览

| 审查维度 | 现状评估 | 关键点 |
| --- | :---: | --- |
| **1. 资金正确性** | **不通过（Blocker）** | `MarkPaidAsync` 事务与条件更新原子性扎实（`Paid` 为严格吸收终态，重复/并发/迟到回调不覆写）；但新增 `PaymentSessions` 依赖的 ASP.NET Core Data Protection 在核心进程 **未配置持久化密钥环**，重启/多副本即 500（**F-B01**）；票据复用未留 TTL 余量（**F-H04**）；`PayAsync` 失败未清空动态选中的 `ProviderId`（**F-M01**）。 |
| **2. 渠道与异步状态** | **不通过（Blocker）** | Stripe 异步支付、PayPal `APPROVED` Capture 校验、取消链接、`ProviderRedirectUrl text` 均已落位；但轮询 **取消了 `PAYING` 订单超期收敛**，支付宝（`ACQ.TRADE_NOT_EXIST`）与 PayPal（3h 后 404）弃单将永久卡在 `PAYING`，占满轮询队列并锁死解绑/删除（**F-B02**）；支付宝 `subject` 未按 256 字节截断（**F-M04**）。 |
| **3. Webhook 与结果页** | **不通过（High）** | SSRF 单源开关、单条异常隔离、毒消息防护、应用缺失处理、事务提交后才 `Signal()` 均已到位；但重试退化为 **5 次 × 固定 10 秒（总窗口仅 40–65 秒）**，下游短暂发版即永久丢单，且多副本无锁（**F-H01**）；结果页超时文案与手动返回不误导支付状态，但 `IsExpired` 提前到查单之前导致 30 分钟边界 410 丢结果（**F-H02**）。 |
| **4. 权限与绑定边界** | **有条件通过（High）** | App Basic 鉴权、限流前置、平台管理鉴权、功能开关隔离、组织管理员隔离均正确；但 `PaymentBindingService` 无在途订单即**硬删绑定**，导致历史订单的退款/争议/迟到回调 404 丢失，且下架商品可跨应用锁死删除（**F-H03**）。 |
| **5. 迁移与快照兼容** | **基本通过（Medium）** | 005/006 执行顺序可行，旧票据迁移、`provider_redirect_url` 改 `text`、模型快照与 `DbContext` 一致；存在 `payment_tickets` 缺 `expires_at` 索引、005 去重未优先保留 `PAID`、006 `Down()` 缩回 `varchar(2000)` 会失败等问题（**F-M05**）。 |
| **6. 前后端契约** | **基本通过（Medium）** | 订单 API 的 `BuyerId`/`TransactionId`/`mode`/`notificationTimedOut`、ILike 搜索、分页、错误重试、结果页停轮询均对齐；但 `?cancelled=1` 仍展示矛盾状态与双按钮（**F-M02**），`Pay` 对 409/410 仍误报“支付渠道暂不可用”（**F-M03**）。 |
| **7. 精简与代码质量** | **需收尾（Medium/Low）** | 整体比前两轮更简洁，但 `docs/payment-module.md` 有 5 处与实码相反（**F-M06**）；工作区混入无关改动 `user.vue`，残留死方法 `ProvidersAsync`、多余 `using` 与未消费字段（**F-L01**）；`GlobalExceptionHandler` 全局改 500 影响面超出支付模块（**F-L02**）。 |
| **8. 测试质量** | **不通过（High）** | 后端 303 例中仅 **6 例** 涉支付（5 例为需环境变量启用的 `[PostgresFact]`），`Modules/Payment` 仍 **0 测试**，核心控制器/鉴权/轮询/Webhook/SSRF/迁移 005–006 均无后端集成测试；`PaymentOrderTests` 用内存 `EphemeralDataProtectionProvider` 直接掩盖了 **F-B01**（**F-H05**）。 |

---

## 二、阻断级发现（Blocker）

### [F-B01] 核心进程未持久化 Data Protection 密钥环且 `PaymentSessions` 未捕获 `CryptographicException`，重启或多副本将导致订单重试与 `APP_TICKET` 结果页 500 崩溃

- **分类**：本轮重构引入的回归
- **位置**：
  - `Program.cs`（全局服务注册未调用 `AddDataProtection().PersistKeysTo...` / `SetApplicationName`）
  - `docker-compose.yaml`、`docker-compose.payment.yaml`（仅 `payment` 容器挂载了 `payment-keys:/app/keys`，核心 `hui-pass` 无任何密钥环持久化配置）
  - `Services/PaymentSessions.cs:16-33, 41-55`（`Protector`、`CheckoutToken`、`TicketAsync`）
- **具体问题**：
  1. 本轮新增 `PaymentSessions` 将 `CheckoutToken` 与 `TicketToken` 用 ASP.NET Core `IDataProtectionProvider` 加密后落库（`payment_orders.checkout_token` / `ticket_token`），以便同单重试或重复访问结果页时解封复用原令牌。
  2. 但核心服务 `AuthCenter`（`Program.cs`）**从未配置 Data Protection 密钥持久化与应用名**，在 Docker 容器中默认将密钥写入容器可写层（`/root/.aspnet/DataProtection-Keys`）。每次重新部署/重建 `hui-pass` 容器，密钥环都会彻底丢失；多副本部署时，各副本各自持有互不相通的密钥环。
  3. 更严重的是，`PaymentSessions.TicketAsync` 第 50–54 行：
     ```csharp
     if (current.TicketToken != null)
     {
         var ticket = protector.Unprotect(current.TicketToken);
         if (await FindTicketAsync(ticket, current.ApplicationId, ct) != null) return ticket;
     }
     ```
     对 `protector.Unprotect` **没有任何 `try/catch (CryptographicException)`**。一旦某笔已支付订单在重启前写过 `ticket_token`（哪怕旧票据早已过期），后续任何刷新 `/pay/result` 的请求都会必抛未捕获的 `CryptographicException` → HTTP 500，而不是降级签发一张新票据。
  4. 同理，`PaymentAppController.CreateOrder` / `Checkout` 在应用幂等重试在途订单时调用 `orders.Sessions.CheckoutToken(order)`，解封失败直接抛 `CryptographicException` → HTTP 500（`PaymentAppController` 只捕获 `PaymentOrderException`）。
- **触发场景**：
  - 核心服务发版/容器重建后 30 分钟内，应用重试在途订单建单，或买家刷新/重开已支付 `APP_TICKET` 订单的结果页；
  - 多副本负载均衡下，请求 A 创建订单/签票落在副本 1，重试或结果页请求落在副本 2。
- **影响**：已支付 `APP_TICKET` 订单在结果页持续 500 无法回跳应用；在途订单幂等重试 500 失败。
- **建议修复**：
  1. 在 `Program.cs` 显式配置 Data Protection 持久化，例如复用核心已强依赖的 Redis（`builder.Services.AddDataProtection().SetApplicationName("AuthCenter.Core").PersistKeysToStackExchangeRedis(...)`）或配置独立持久化卷并在 `docker-compose.yaml` 中声明。
  2. `PaymentSessions.TicketAsync` 捕获 `CryptographicException`（解封失败时忽略旧 `TicketToken` 并签发新票据覆盖）；`PaymentSessions.CheckoutToken` 捕获 `CryptographicException` 并转为受控的 `PaymentOrderException("支付会话不可重发，请查询原订单状态")`（返回 422 而非 500）。

---

### [F-B02] 后台轮询取消 `PAYING` 订单超期收敛且遗漏 `PAYING && ProviderReference == null`，支付宝/PayPal 弃单将永久滞留 `PAYING` 并锁死解绑与删除

- **分类**：本轮重构引入的回归（回退 H-04 / R2-H02）
- **位置**：
  - `Services/PaymentOrderPollingService.cs:36-44`（`PollOnceAsync`）
  - `Services/PaymentOrderService.cs:223-253`（`SyncOrderAsync`）
  - `Modules/Payment/Alipay.cs:88`（`QueryAsync`）
  - `Modules/Payment/PayPal.cs:169`（`FetchOrderAsync`）
  - `Services/PaymentBindingService.cs:9-10`（`OpenOrders`）
- **具体问题**：
  1. 本轮精简将 `PaymentOrderPollingService.cs:36-41` 改为：
     ```csharp
     // 本地只过期未发起支付的订单；渠道受理后以其明确的终态为准。
     await db.PaymentOrders.Where(o => o.Status == PaymentOrderService.Pending && o.ProviderReference == null
             && o.CreatedAt <= cutoff)
         .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, PaymentOrderService.Expired)
             .SetProperty(o => o.UpdatedAt, now), ct);
     ```
     完全删除了对 `PAYING` 订单超过 `UnpaidMaxAgeHours`（默认 24 小时）后的本地过期收敛。
  2. 该假设在真实支付渠道下**不成立**：
     - **支付宝**：`Alipay.CreateAsync` 只在本地拼装签名跳转链接，在买家登录支付宝收银台前，支付宝服务器根本没有这笔交易。买家关闭页面后，每次 `alipay.trade.query` 都返回 `code = "40004"`（`ACQ.TRADE_NOT_EXIST`），`Alipay.cs:88` 将所有 `code != "10000"` 映射为 `"PENDING"`——**支付宝永远不会给未登录弃单返回 `TRADE_CLOSED`**。
     - **PayPal**：未批准订单约 3 小时在 PayPal 侧过期，随后 `GET /v2/checkout/orders/{id}` 返回 `CREATED` 或 HTTP 404（`RESOURCE_NOT_FOUND`）；`PayPal.FetchOrderAsync:169` 调用 `EnsureSuccessStatusCode()` 抛 `HttpRequestException` → 支付服务返 503 → `SyncOrderAsync` 打日志直接返回，**永远不会标记 `EXPIRED`**。
     - **微信支付**：`WeChatPay.CreateAsync` 未传 `time_expire`，未扫码订单长期处于 `NOTPAY`（`"PENDING"`）。
     - **下单中断孤儿**：若核心进程在 `PayAsync` 原子置 `Status = PAYING`（`ProviderReference = null`）之后、写入 `ProviderReference` 之前异常重启，该记录既不满足第 37 行 `Status == Pending`，也不满足第 42 行 `ProviderReference != null`，**永不轮询且永不过期**。
- **触发场景**：任意买家点击支付宝/PayPal 支付后未完成即关闭浏览器；或 `PayAsync` 执行渠道下单期间核心进程重启。
- **影响**：
  1. 弃单永久停留在 `PAYING`。只要累积超过 20 笔，每 15 秒持续占满 `Take(20)` 批次，无限向支付宝/PayPal 发起无效查单并造成正常订单轮询饥饿；
  2. `PaymentBindingService.OpenOrders(db)` 将所有 `PAYING` 订单视为在途（`InFlight = true`），导致管理员**永久无法删除或改绑该支付宝/PayPal 提供商，也永久无法删除对应商品和应用**；
  3. 直接违背 `docs/payment-module.md:21` 对 `UnpaidMaxAgeHours` 的行为说明。
- **建议修复**：
  1. 在 `SyncOrderAsync` / `PollOnceAsync` 恢复对 `PAYING` 订单的超期收敛：当 `order.CreatedAt <= cutoff` 且渠道明确查得仍未支付（包括 `PENDING`、支付宝 `ACQ.TRADE_NOT_EXIST`、PayPal 404 `RESOURCE_NOT_FOUND`；仅 5xx/网络超时等 `Unavailable` 豁免）时，使用条件更新置为 `EXPIRED`。
  2. 在 `WeChatPay.CreateAsync` 传入 `time_expire`、在 `Alipay.CreateAsync` 传入 `timeout_express`/`time_expire` 与站点超期策略对齐。
  3. 对 `Status == PAYING && ProviderReference == null` 增加卡死恢复：超过短阈值（如 2 分钟）后，对以 `OrderNo` 为渠道单号的支付宝/微信先查单，其余在超期后置 `EXPIRED`（或确认未建单后回退 `PENDING`）。

---

## 三、高危级发现（High）

### [F-H01] Webhook 重试策略倒退为 5 次固定 10 秒间隔（总窗口仅 ~40–65 秒），且多副本仍无锁重复投递

- **分类**：本轮重构引入的回归（重试退避倒退）+ 旧问题仍未修复（多副本锁，关联 M-06）
- **位置**：
  - `Services/PaymentWebhook.cs:21`（`MaxAttempts = 5`）
  - `Services/PaymentWebhook.cs:113-116`（`ProcessDue` 无锁读取）
  - `Services/PaymentWebhook.cs:178-184`（`Fail` 固定 `AddSeconds(10)`）
- **具体问题**：
  1. 第二轮修复时 Webhook 为 10 次指数退避，本轮精简改为 `MaxAttempts = 5` 且每次失败固定 `NextAttemptAt = DateTime.UtcNow.AddSeconds(10)`。5 次投递在 `0s / 10s / 20s / 30s / 40s`（即使叠加每次 5 秒超时也仅 ~65 秒）全部耗尽，耗尽后永久放弃，且无管理端查看失败通知或手动重放入口。
  2. 本轮轮询服务已引入基于数据库 `UpdatedAt` 的原子抢占来协调多副本，但 `PaymentWebhookDispatcher.ProcessDue` 仍为无锁 `SELECT ... Take(20)`，多副本部署会并发重复投递同一批通知。
- **触发场景**：下游业务应用执行一次 1–2 分钟滚动升级、遇到短暂 502 或数据库主从切换时恰有用户完成支付；或 AuthCenter 多副本部署。
- **影响**：下游极易永久丢失 `payment.succeeded` 通知，导致用户已付款但业务未履约（尤其是 `CENTER_RESULT` 模式在结果页超时手动返回后，若应用未补查单将直接漏单）；多副本下重复推送消耗上游资源并产生并发写冲突。
- **建议修复**：恢复指数退避并拉长总窗口（例如 8–10 次：`5s, 15s, 30s, 60s, 3m, 10m, 30m, 1h`，总计覆盖数小时，同时保持结果页 `ReturnTimeout = 2min` 让用户无需久等）；使用 PostgreSQL `FOR UPDATE SKIP LOCKED` 或 `next_attempt_at` 原子抢占认领通知；并在管理后台补充失败通知列表与重放能力。

---

### [F-H02] 结果页与渠道回跳将 `IsExpired(order)` 提前到 `SyncOrderAsync` 之前，30 分钟边界完成支付直接返回 410

- **分类**：本轮重构引入的回归（R2-M01 修复被回退）
- **位置**：
  - `Controllers/PaymentStoreController.cs:111-118`（`Result`）
  - `Controllers/PaymentStoreController.cs:152-160`（`ProviderReturn`）
- **具体问题**：
  第二轮修复 `R2-M01` 已改为“结果页先查单再判断过期窗口”，但本轮精简将两者均改回先判过期：
  ```csharp
  if (IsExpired(order)) return StatusCode(410);
  if (enabled) await orders.SyncOrderAsync(order, false, ct);
  ```
  `IsExpired` 对非 `PAID` 订单直接比较 `order.CheckoutTokenExpiresAt <= DateTime.UtcNow`（下单后 30 分钟）。
- **触发场景**：买家下单后在第 29 分 50 秒在渠道完成支付，第 30 分 05 秒跳回 `/api/pay/provider-return/{orderNo}?token=...` 或前端轮询 `/result`，此时渠道异步通知尚未到达，库中订单仍为 `PAYING`。接口直接返回 **410 Gone**，跳过 `SyncOrderAsync`。
- **影响**：已成功扣款的买家被告知“支付会话无效或已过期”，无法拿到跳转链接或票据；PayPal 订单错失即时 Capture 机会，被迫等待后台轮询。
- **建议修复**：对 `Status == PAYING` 且在过期宽限窗口内（例如 `CheckoutTokenExpiresAt` 之后 15 分钟内）的订单，先执行 `SyncOrderAsync` 收敛真实状态，再执行 `IsExpired(order)` 检查（若查单已变为 `PAID`，自动按 `PaidAt + 30min` 窗口放行）。

---

### [F-H03] `PaymentBindingService` 无在途订单即硬删绑定且允许改绑，破坏历史订单退款/争议/迟到回调，并存在下架商品跨应用锁死删除

- **分类**：本轮重构引入的回归
- **位置**：
  - `Services/PaymentBindingService.cs:29-56`（`ChangeAsync`）
  - `Controllers/PaymentController.cs:96, 260-264`（`Delete`、`Notify`）
  - 对比 `docs/payment-module.md:10`
- **具体问题**：
  1. **硬删绑定导致售后/迟到回调 404**：当某提供商没有 `PENDING/PAYING` 订单（但存在大量已完成的 `PAID` 订单）时，管理员解绑该提供商，`ChangeAsync` 第 37 行直接执行 `db.PaymentBindings.Remove(row.Binding)`。此后渠道推送的退款（`charge.refunded`、`PAYMENT.CAPTURE.REFUNDED`）、拒付争议（`charge.dispute.*`）或迟到成功回调访问 `/api/modules/payment/notify/{channel}/{callbackId}` 全部返回 **404**，事件记录与告警彻底丢失。
  2. **同应用重绑静默更换回调 URL**：应用 A 在有在途订单时解绑提供商 P（软停用保留 `CallbackId`），待在途订单完成后再次绑定回应用 A。第 47 行判断 `row.Binding.IsActive || row.InFlight` 为 `false`，落入第 52–54 行用全新 `CallbackId` 覆盖旧记录，导致渠道商户后台已配置的旧 Webhook URL 静默失效。
  3. **下架商品跨应用锁死删除**：第 30 行解绑检查仅校验 `p.Enabled`（上架商品），不拦截下架商品。若应用 A 有下架商品引用了提供商 P，管理员可将 P 解绑并改绑到应用 B；此后管理员要删除属于应用 B 的提供商 P 时，`PaymentController.Delete:96` 检查全表 `db.PaymentProducts.AnyAsync(p => p.ProviderIds.Contains(id))`（不限应用与上下架），应用 A 的历史下架商品将反过来锁死应用 B 无法删除提供商。
- **触发场景**：生产商户解绑/轮换曾产生过真实交易的支付提供商，或应用存在下架商品时将提供商改绑至其他应用。
- **影响**：已支付交易的退款/争议审计链路断裂；同应用重绑引发静默丢回调；跨应用删除死锁；与 `docs/payment-module.md` 文档描述完全背离。
- **建议修复**：
  1. 解绑时校验所有引用该提供商的商品（含下架商品），与 `PaymentController.Delete` 口径保持一致；
  2. 对存在历史已支付订单（或在退款/争议保留期内）的绑定保留软停用记录而非硬删；同应用重新绑定自己的停用记录时保留原 `CallbackId`；若业务确需支持零历史交易提供商改绑他用，再在切换应用时轮换 `CallbackId`；
  3. 同步更新 `docs/payment-module.md`。

---

### [F-H04] `PaymentSessions.TicketAsync` 无 TTL 余量复用临近过期票据致应用查票 404，且隐式依赖调用方传入已跟踪实体

- **分类**：新发现（本轮 `PaymentSessions` 实现缺陷）
- **位置**：`Services/PaymentSessions.cs:41-64`（`TicketAsync`）
- **具体问题**：
  1. `TicketAsync` 第 50–54 行解封 `current.TicketToken` 后调用 `FindTicketAsync(ticket, current.ApplicationId, ct)`，而 `FindTicketAsync` 仅判断 `t.ExpiresAt > DateTime.UtcNow`。若既有票据签发于 9 分 58 秒前、仅剩 2 秒过期，`TicketAsync` 仍直接复用该票据返回给结果页；浏览器重定向回应用后再由应用服务端调 `/api/payment/app/tickets/query`，耗时稍超 2 秒即返回 **404**。
  2. 第 45 行使用 `.AsNoTracking()` 锁表查询 `current`，但第 57 行直接写回调用方入参 `order.TicketToken` 并依赖 `db.SaveChangesAsync(ct)` 持久化。一旦未来有调用方以 `AsNoTracking()` 加载 `order` 传入 `TicketAsync`，`ticket_token` 会静默不落库，退化为每次轮询无限新写 `payment_tickets`。
- **触发场景**：买家在支付完成约 10 分钟时重新打开/刷新 `APP_TICKET` 结果页；或新增只读查询路径调用 `TicketAsync`。
- **影响**：应用侧查票偶发 404 导致履约失败；存在隐蔽的 EF 跟踪态耦合陷阱。
- **建议修复**：在 `TicketAsync` 复用旧票据时要求至少保留安全余量（如 `t.ExpiresAt > DateTime.UtcNow.AddMinutes(2)`），否则签发新 10 分钟票据；将 `ticket_token` 更新改为基于跟踪实体或 `ExecuteUpdateAsync` 显式更新。

---

### [F-H05] 自动化测试严重失衡（后端 303 例仅 6 例涉支付，`Modules/Payment` 仍为 0 测试），新增风险路径几乎全在盲区

- **分类**：旧问题仍未修复（关联 M-07 / R2-M09）
- **位置**：
  - `Modules/Payment/`（0 个测试项目/用例）
  - `tests/AuthCenter.Tests/PaymentModuleTests.cs`（2 例：1 `[Fact]` + 1 `[PostgresFact]`）
  - `tests/AuthCenter.Tests/PaymentOrderTests.cs`（1 例 `[PostgresFact]`）
  - `tests/AuthCenter.Tests/PaymentBindingLifecycleTests.cs`（3 例 `[PostgresFact]`）
  - `web/scripts/interaction.test.mjs`（22 例支付测试全为 Mock JSON 夹具）
- **具体问题**：
  1. 所谓“后端 303/303”中，与支付模块相关的仅有 **6 个测试**（其中 5 个 `[PostgresFact]` 依赖 `AUTHCENTER_TEST_POSTGRES` 环境变量，未配置时默认跳过），占比不足 2%。
  2. **`Modules/Payment/` 仍为 0 自动化测试**，四渠道（Stripe/PayPal/Alipay/WeChatPay）的签名/验签、PEM 解析、PayPal Capture、Stripe 异步支付、金额解析和内部令牌均无 CI 保障。
  3. 核心后端 **0 集成测试** 覆盖：`PaymentAppAuthenticationHandler`、`PaymentAppController`（含 `BuyerId`）、`PaymentStoreController`（含 `notificationTimedOut`、410 边界、开关关闭行为）、`PaymentOrderPollingService`（`PeriodicTimer`/超期/异常隔离）、`PaymentWebhookDispatcher`（HMAC 签名、SSRF `IsBlocked`/`ConnectSafeAsync`、重试、毒消息、缺失应用）、`PaymentController.Orders`（分页/`BuyerId`/`TransactionId` ILike 搜索）、`PaymentController.Notify` 关联订单入账与迟到/金额不符场景，以及迁移 005/006 对存量脏数据的真实升级路径。
  4. `PaymentOrderTests.cs:48` 使用内存 `EphemeralDataProtectionProvider`，彻底掩盖了生产环境未持久化 Data Protection 密钥环的阻断缺陷（**F-B01**）。
  5. 前端 `interaction.test.mjs` 的 22 例虽较好覆盖了管理页与公开页 UI 状态机，但全部基于手写 Mock JSON，且第 686–695 行直接把 `?cancelled=1` 矛盾行为写成了正向断言（见 **F-M02**）。
- **影响**：本轮重构引入的所有阻断与高危回归（`F-B01`、`F-B02`、`F-H01`~`F-H04`）均未被 303/74 门禁拦截。
- **建议修复**：
  1. 为 `Modules/Payment` 建独立 xUnit 测试项目并纳入解决方案与 CI；
  2. 在 `AuthCenter.Tests` 补齐上述控制器、鉴权、轮询、Webhook SSRF、并发 `MarkPaidAsync`、DataProtection 跨实例解封以及迁移 005/006 存量升级的真实 PostgreSQL 集成测试。

---

## 四、中危级发现（Medium）

### [F-M01] `PayAsync` 渠道建单失败回滚未清除动态选中的 `ProviderId`/`ProviderChannel`，模式二未预选渠道订单首付失败后被锁死在故障渠道

- **分类**：新发现
- **位置**：`Services/PaymentOrderService.cs:175-194, 216-220`（`PayAsync`）
- **触发场景**：应用调用 `POST /api/payment/app/checkout-sessions` 创建 `CENTER` 订单时未指定 `providerId`（`order.ProviderId == null`）。买家在 `/pay/checkout` 选择渠道 A 发起支付，渠道 A 返回 400 或 503 失败。`PayAsync` 第 191–194 行已把数据库 `ProviderId`/`ProviderChannel` 设为渠道 A，但第 217–218 行回滚时只恢复了 `Status = Pending`，未把 `ProviderId`/`ProviderChannel` 置回 `null`。
- **影响**：买家无法改选渠道 B（触发第 177 行 `"订单支付方式不可更改"`），刷新页面后支付方式选择列表消失，只能整单作废重下。
- **建议修复**：在 `PayAsync` 入口记录 `var presetProvider = order.ProviderId != null;`；当 `CreateAsync` 失败回滚且 `!presetProvider` 时，同时将 `ProviderId` 与 `ProviderChannel` 复位为 `null`。

---

### [F-M02] 渠道取消回跳 `?cancelled=1` 前后端契约矛盾：虚报“订单已取消”、误导“可重选支付方式”并同时显示两个按钮

- **分类**：旧问题仍未修复（关联 R2-M02）
- **位置**：
  - `web/src/views/pay/checkout.vue:276-290, 349-388`
  - `web/src/locales/zh-CN/app.ts:177`、`web/src/locales/en-US/app.ts:177`
  - `Services/PaymentOrderService.cs:172, 198`
- **触发场景**：买家在 Stripe 或 PayPal 收银台点击取消，回跳 `/pay/checkout?token=...&cancelled=1`。后端订单状态仍为 `PAYING` 且已锁定 `ProviderId` 与 `redirectUrl`。前端却同时：(1) 将状态标签强行显示为「订单已取消」；(2) 提示「本次支付已取消，可重新选择支付方式继续支付」（实际不可重选）；(3) 同时渲染「继续前往支付」和「重新支付」两个按钮，点击「重新支付」仅重调 `/pay` 取回同一个 `redirectUrl` 却不跳转。
- **影响**：买家在取消后看到自相矛盾的提示和无效按钮，体验割裂。
- **建议修复**：若架构保持“单订单单渠道会话”，`?cancelled=1` 应保持真实状态「支付中」、提示“上次跳转已取消，可继续前往支付或重新下单”，仅展示「继续前往支付」一个主按钮；若需支持真正换渠道重付，需在后端支持安全关闭旧会话或引入多支付尝试模型。

---

### [F-M03] `PaymentStoreController.Pay` 对 `409`/`410` 仍统一误报“支付渠道暂不可用”；`Result`/`ProviderReturn` 未校验 `module.Installed`

- **分类**：旧问题仍未修复（关联 R2-M02 / R2-H07）
- **位置**：
  - `Controllers/PaymentStoreController.cs:95-97`（`Pay`）
  - `Controllers/PaymentStoreController.cs:111-162`（`Result`、`ProviderReturn`）
- **触发场景**：
  1. 订单状态已变更/已结束（`PayAsync` 返 `409`）或令牌刚过期（`PayAsync` 返 `410`）时，第 97 行仍返回 `"支付渠道暂不可用"`；
  2. 环境未安装支付模块（`!module.Installed`），但历史数据库仍保留旧订单时，匿名持旧 token 请求 `/api/pay/checkout/{token}/result` 或 `/api/pay/provider-return/{orderNo}` 不会返回 404，仍会查库返回订单状态。
- **影响**：误导前端用户排查方向；未安装模块时公开只读端点仍暴露历史订单信息。
- **建议修复**：`Pay` 按状态码映射准确错误文案（`409` → `"订单状态已变更或已结束"`，`410` → `"支付会话已过期"`，`400` → `"支付请求参数无效"`，`503` → `"支付渠道暂不可用"`）；`Result` 与 `ProviderReturn` 入口增加 `if (!module.Installed) return NotFound();`。

---

### [F-M04] 渠道适配器与 Webhook 边缘健壮性缺口：支付宝 `subject` 未截断、微信 `amount.total` 未判数字类型、Webhook 漏封 6to4 等 IPv6 段且未设连接生命周期

- **分类**：旧问题仍未修复 + 新发现（关联 R2-L04 / R2-L05）
- **位置**：
  - `Modules/Payment/Alipay.cs:40`（`CreateAsync`）
  - `Modules/Payment/WeChatPay.cs:48, 88`（`VerifyAsync`、`QueryAsync`）
  - `Modules/Payment/Program.cs:117, 134, 151`（`request.Create!`、`request.Query!`）
  - `Services/PaymentWebhook.cs:52, 85-95`（`CreateClient`、`IsBlocked`）
- **触发场景**：
  1. 商品标题超过 85 个中文字符（UTF-8 > 256 字节，核心允许 200 字符）时，PayPal（127 字符）和微信（127 UTF-8 字节）已截断，但支付宝未截断导致下单被拒；
  2. 微信回调/查单 `amount.total` 异常为 `null` 时调用 `total.GetInt64()` 抛 `InvalidOperationException`；
  3. 支付服务内部接口收到缺失 `create`/`query` 的 JSON 时触发 `NullReferenceException`（500）；
  4. Webhook 目标域名解析到 6to4（`2002::/16`）、本地 NAT64（`64:ff9b:1::/48`）或基准测试段（`2001:2::/48`）时未被 `IsBlocked` 拦截；单例 `SocketsHttpHandler` 未设置 `PooledConnectionLifetime`，长连接无法及时感知 DNS 变更。
- **影响**：长中文商品名支付宝下单失败；边缘异常返回非预期 500/503；SSRF 纵深防护不完整。
- **建议修复**：支付宝 `subject` 使用 `TruncateUtf8Bytes(request.Subject, 256)`；微信先判 `ValueKind == JsonValueKind.Number && TryGetInt64`；内部接口对 `request.Create`/`request.Query` 判空返 400；`IsBlocked` 补封上述保留网段并配置 `PooledConnectionLifetime = TimeSpan.FromMinutes(2)`。

---

### [F-M05] 迁移 005/006 兼容与性能隐患：`payment_tickets` 缺 `expires_at` 索引、005 去重未优先保 `PAID`、006 降级脚本遇长 URL 会失败

- **分类**：新发现（迁移兼容性审查）
- **位置**：
  - `Migrations/20261219000500_PaymentHardening.cs:18-22, 30-37`
  - `Migrations/20261219000600_PaymentOrderTokens.cs:30`
  - `Services/PaymentOrderPollingService.cs:34`
- **具体问题**：
  1. `PaymentOrderPollingService.PollOnceAsync` 每 15 秒执行 `DELETE FROM payment_tickets WHERE expires_at <= now`，但 `payment_tickets` 仅有主键 `ticket_hash` 和索引 `order_no`，缺少 `expires_at` 索引，高流量下每 15 秒触发全表扫描。
  2. 迁移 005 对重复 `(application_id, app_order_no)` 按 `ORDER BY created_at, order_no` 保留第一条并将其余置 `NULL`。若旧库中较早的重复单为 `FAILED/EXPIRED` 而较晚的一笔为 `PAID`，升级会把已支付订单的 `app_order_no` 清空。
  3. 迁移 006 `Down()` 执行 `ALTER COLUMN provider_redirect_url TYPE character varying(2000)`，一旦存量出现过超过 2000 字符的支付宝链接，降级脚本会报错中止；另外存量升级前 30 分钟内的在途订单（`checkout_token IS NULL`）若应用发起幂等重试会收到 422（虽不影响既有用户继续打开收银台，但需在升级指引中说明）。
  - 核验确认：迁移 `001`–`006` 的顺序、表结构、索引与 `AuthCenterDbContext.cs` 及 `AuthCenterDbContextModelSnapshot.cs` 保持一致，无漂移。
- **影响**：定时清理产生不必要的全表扫描；极端脏数据升级可能丢弃已支付单的 `app_order_no`；无法无损回滚 006。
- **建议修复**：补充 `CREATE INDEX ix_payment_tickets_expires_at ON payment_tickets(expires_at)`；005 去重排序改为优先保留 `PAID`；升级文档注明 006 回滚限制。

---

### [F-M06] `docs/payment-module.md` 与最新重构实码存在 5 处关键契约背离

- **分类**：本轮重构引入的回归（文档失同步）
- **位置**：`docs/payment-module.md:10, 18, 21, 22`
- **具体背离**：
  1. **绑定与改绑（第 10 行）**：文档称“取消绑定会停用绑定，但保留回调记录以接收迟到通知；重新绑定同一应用会恢复原地址。同一提供商不能改绑到其他应用” → 实码（`PaymentBindingService.cs`）无在途订单即硬删、在途结束后允许改绑其他应用、同应用重绑也会换新 `CallbackId`。
  2. **Webhook 重试（第 18、22 行）**：文档称“指数退避重试，最多 10 次” → 实码（`PaymentWebhook.cs`）为固定 10 秒间隔、最多 5 次。
  3. **未支付超期（第 21 行）**：文档称“超过 `Payment:UnpaidMaxAgeHours`（默认 24 小时）仍未支付且渠道确认未完成时才标记为 `EXPIRED`” → 实码（`PaymentOrderPollingService.cs`）只过期 `PENDING && ProviderReference == null`，永不过期 `PAYING`。
  4. **返回地址白名单（第 18 行）**：文档称“应用回调地址必须与应用已登记的 redirect URI 同源” → 实码（`PaymentOrderService.cs:22`）已改为 `RedirectUriPolicy.IsAllowed`，要求**精确匹配**或站点根路径 `/*` 通配符（仅登记 `https://app.example/oauth/cb` 无法放行 `https://app.example/pay/done`）。
  5. **环回地址开关（第 22 行）**：文档称“本地联调可显式设置 `Payment__AllowLoopback=true`（或公开基址为环回地址）” → 实码（`PaymentWebhook.cs:39`）仅读取 `Payment:AllowLoopback`。
- **影响**：接入方和运维按文档配置回调白名单、评估 Webhook 容错或执行解绑操作时将直接踩坑。
- **建议修复**：先修复上述代码回归项（`F-B02`、`F-H01`、`F-H03`），再按最终落地的真实行为全面校对更新 `docs/payment-module.md`。

---

## 五、低危级与精简质量发现（Low）

### [F-L01] 工作区混入无关改动（`user.vue`）及多处重构残留死代码与未消费字段

- **分类**：本轮重构引入的回归 / 仅优化建议
- **位置**：
  - `web/src/views/managements/user/user.vue:294`（将群组树右键菜单由 `v-if="userStore.isPlatformAdmin"` 改为 `v-if="userStore.isAdmin"`，属于对基线提交 `57d6ea64` 组织管理员子群组功能的补丁，与支付模块完全无关）
  - `Services/PaymentModule.cs:14, 39-45`（`ProvidersAsync` 与 `Provider` record 在生产代码已零调用方，仅被 `PaymentModuleTests.cs:67` 调用）
  - `tests/AuthCenter.Tests/PaymentOrderTests.cs:4-12`（6 条未使用的 `using` 引用）
  - `Controllers/PaymentStoreController.cs:87, 145` & `web/src/views/pay/types.ts`（公开 `/checkout` 与 `/result` 仍下发前端未使用的 `returnUrl`、`hasReturnUrl`、`state`、`providerChannel`，且在支付前就将应用 `returnUrl`/`state` 暴露给匿名收银台）
  - `Services/PaymentOrderService.cs:19`（`public PaymentSessions Sessions => sessions;` 仅用于转发依赖注入）
- **建议修复**：将 `user.vue` 拆回独立非支付提交；清理死代码、冗余 `using` 与公开接口未消费字段；控制器直接注入 `PaymentSessions`。

---

### [F-L02] `GlobalExceptionHandler` 全局修改为返回 HTTP 500 且脱敏，变更影响面超出支付模块

- **分类**：仅优化建议
- **位置**：`Handler/GlobalExceptionHandler.cs:10-11`
- **具体说明**：此前全站未处理异常返回 HTTP 200 并透传 `exception.Message`，本轮直接全局改为 HTTP 500 + 固定文本 `"服务器处理请求时发生错误"`。从安全角度看这是正确方向，但因直接修改了全局异常处理器而非仅限支付路由，需确认所有存量非支付接口与外部调用方不依赖旧的“HTTP 200 + 错误文案”行为，并在发布说明中标注。

---

### [F-L03] `payment-notify` 仍为全局 16 并发限流无来源隔离；`PaymentAppAuthenticationHandler` 401 缺 `WWW-Authenticate` 头

- **分类**：旧问题仍未修复（关联 R2-L05 / R2-L06）
- **位置**：`Program.cs:122`、`Handler/PaymentAppAuthenticationHandler.cs:49-54`
- **具体说明**：16 个并发槽全局共享，单个需耗时 10 秒外部回传验签的 PayPal 回调路径若遭伪造并发压测，可能挤占 Stripe/支付宝/微信的正常回调通道；HTTP Basic 鉴权失败的 401 响应仍缺少标准 `WWW-Authenticate: Basic` 头。
- **建议修复**：按 `callbackId` 或来源 IP + 渠道分片限流；401 补充 `WWW-Authenticate: Basic` 响应头。

---

### [F-L04] `SyncOrderAsync` 的 `confirm == true` 与后台轮询仍可能并发重叠；前后端零小数币种表差 2 个币种

- **分类**：仅优化建议
- **位置**：
  - `Services/PaymentOrderService.cs:229`
  - `Modules/Payment/Provider.cs:156-162` vs `web/src/utils/currency.ts:2-4`
- **具体说明**：后台轮询刚抢占 `UpdatedAt` 发起上游请求尚未返回时，买家回跳携带 `confirm = true` 会跳过 3 秒冷却并再次抢占 `UpdatedAt` 发起并发上游请求（虽因 `PayPal-Request-Id` 与 `MarkPaidAsync` 原子性不致双入账，但会造成重复上游调用）；另前端 `currency.ts` 含 `UYI`/`XPF` 而后端 `Provider.cs` 未将其列为零小数币种。
- **建议修复**：对齐前后端零小数币种列表；需要严格单飞时可在进程内按 `OrderNo` 合并在途查询任务。

---

### [F-L05] 仍待实盘前确认的既有产品与纵深安全边界

- **分类**：旧问题仍未修复（既有规划边界）
- **清单**：
  1. **退款 / 争议 / 关单 API** 尚未实现（需先修复 `F-H03` 防止解绑后丢失退款/争议回调，并建立人工对账 SOP）；
  2. **应用支付凭据隔离**：应用支付 API 与 Webhook 签名仍复用 OIDC `ClientSecret`，未拆分独立支付密钥与轮换机制；
  3. **URL 令牌泄露面**：`checkoutToken` 与 `payment_ticket` 仍经 URL 查询参数传递（已配置 `no-store`、`no-referrer` 且 `PerformanceLog` 已对路径脱敏，但反代/网关访问日志仍需运维显式脱敏查询参数）；
  4. **支付宝沙箱开关** 仍未支持；
  5. **`PaymentController.DeleteProduct`** 尚未像 `SaveProduct` 那样校验开关版本 `Version` 并在事务内检查在途订单。

---

## 六、本轮亮点与正面核验

为避免片面，以下本轮改进经源码逐行核验确认**已扎实落地**：

1. **`MarkPaidAsync` 原子入账**：在单事务内通过带状态前置条件（`Pending || Paying`）的 `ExecuteUpdateAsync` 原子转换状态，仅对首次状态翻转（`changed == 1`）创建 `PaymentNotification`，与 `PaymentEvent` 一并提交，提交成功后再 `webhookQueue.Signal()`；重复回调、并发查单、迟到回调均无法覆写 `PAID` 或重复发通知。
2. **多渠道协议修正**：`Modules/Payment/Dockerfile` 已修正为合法 `HEALTHCHECK CMD` 且 `/health` 豁免内部令牌；PayPal 仅在原始状态 `APPROVED` 时发起 Capture、不吞 5xx/429、校验 `captures[0].status == COMPLETED` 与金额币种一致；Stripe `QueryAsync` 保持 `complete + unpaid` 为 `PENDING`；`ProviderRedirectUrl` 已迁移为 `text`。
3. **限流与无状态路径**：`/pay`、`/api/pay`、`/api/payment/app`、`/api/modules/payment/notify` 均跳过 Session 初始化；`UseRateLimiter()` 前移至 `UseAuthorization()` 之前，有效拦截未认证 Basic 爆破；`/api/{**slug}` 返回 404 不再被 SPA 兜底；`PerformanceLog` 对支付无状态路径按路由模板脱敏。
4. **管理端订单与权限隔离**：管理员订单列表支持 `BuyerId`/`TransactionId` 展示及转义后的大小写不敏感 `ILike` 搜索；`PaymentBindingLifecycleTests` 补齐了 3 个真实 PostgreSQL 测试，验证了离线编辑、组织管理员隔离与部分删除保护。

---

## 七、合并/上线前必须完成的收口清单

1. **P0（合并前必改）**：
   - 修复 **F-B01**：核心 `Program.cs` + `docker-compose.yaml` 持久化 Data Protection 密钥环，`PaymentSessions` 安全处理 `CryptographicException`。
   - 修复 **F-B02**：恢复 `PAYING` 订单超期收敛（含支付宝 `ACQ.TRADE_NOT_EXIST`、PayPal 404 过期及 `PAYING && ProviderReference == null` 孤儿恢复）。
   - 修复 **F-H01**：恢复 Webhook 指数退避（建议 8–10 次覆盖数小时）并补充多副本数据库抢占锁。
   - 修复 **F-H02**：`Result` 与 `ProviderReturn` 在宽限窗口内先查单再判 410。
   - 修复 **F-H03**：明确并统一绑定停用/改绑策略，解绑校验下架商品，避免丢历史退款回调与跨应用锁死删除。
   - 修复 **F-H04**：`TicketAsync` 复用票据增加 TTL 安全余量并解除隐式跟踪态依赖。
2. **P1（实盘前必补）**：
   - 修复 **F-H05**：为 `Modules/Payment` 建立自动化测试工程，补齐核心控制器/鉴权/轮询/Webhook SSRF/迁移 005–006 真实 PostgreSQL 集成测试。
   - 收敛 **F-M01**~**F-M06**（`PayAsync` 回滚清除动态 `ProviderId`、`?cancelled=1` 契约对齐、`Pay` 409/410 提示文案、支付宝 `subject` 截断、补 `ix_payment_tickets_expires_at` 索引、全面校对 `docs/payment-module.md`）并拆离无关改动 `user.vue`。
