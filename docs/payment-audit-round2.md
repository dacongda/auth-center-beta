# 支付中心第二轮独立代码级审计报告

> 修复情况见 [payment-audit-round2-fixes.md](./payment-audit-round2-fixes.md)。

- **审计对象**：AuthCenter 支付中心实现（工作目录 `/mnt/d/source_code/many-test/AuthCenter/.agents/worktrees/dsh-d8068a6d-0fce`）
- **基线参考**：第一轮审计报告 [payment-audit.md](./payment-audit.md)、修复记录 [payment-audit-fixes.md](./payment-audit-fixes.md) 及全部相关实际源码、迁移、前端视图、部署配置与测试。
- **审计目标**：
  1. 逐项源码级核验第一轮 20 项发现是否真正修复、是否不完整或引入新回归；
  2. 独立排查遗漏缺陷，重点聚焦订单/资金一致性、鉴权与限流、公开接口、Webhook SSRF 与队列、票据、后台轮询、环境变量/部署、迁移兼容性与前后端契约；
  3. 评估仍未解决的审计边界，给出实盘上线前的强制补齐清单。

---

## 审计总览

| 严重级别 | 数量 | 第一轮修复引入回归 | 第一轮修复未生效 / 不完整 | 本轮新发现 |
| --- | :---: | :---: | :---: | :---: |
| **阻断（Blocker）** | 2 | 2（含 1 项叠加新发现） | 0 | 0 |
| **高危（High）** | 7 | 3 | 3 | 1 |
| **中危（Medium）** | 9 | 3 | 5 | 1 |
| **低危（Low）** | 6 | 0 | 4 | 2 |
| **合计** | **24** | **8** | **12** | **4** |

> **总体结论：核心架构和大量第一轮高危问题已明显收敛（如 PEM 私钥保存、微信单号与响应验签、支付宝 UTC+8 与查单验签、B-04 前端崩溃、独立 `PaymentApp` 鉴权、独立票据表与条件更新基座），但当前版本仍不建议直接上线实盘收款。**
>
> 原因有三：
> 1. **存在 2 项阻断级问题**：`Modules/Payment/Dockerfile` 的 `HEALTHCHECK CMD-SHELL` 语法错误导致支付镜像无法构建；PayPal 轮询/查单对未批准订单无条件发起带固定 `PayPal-Request-Id` 的 `/capture` 且未校验 `capture.status == COMPLETED`。
> 2. **存在 7 项高危问题**：`MarkPaidAsync` 仍可竞态覆写终态订单、`PayAsync` 客户端断连导致订单永久卡死在 `PAYING` 无引用状态、`PaymentBinding` 软停用导致已解绑提供商永久无法删除且应用编辑页误导可改绑、Stripe 异步支付在 `QueryAsync` 被误标 `FAILED`、Webhook `allowLoopback` 误判生产环境且批处理异常可永久阻塞整个队列、`/api/payment/app/*` 未认证请求绕过限流、以及关闭开关后 PayPal 仍可扣款且 `Result` 签票后查票 404。
> 3. **测试盲区未实质消除**：`Modules/Payment/` 仍为 **0 测试**（与 `docs/payment-audit-fixes.md` 中的描述不符），后端控制器、轮询、Webhook SSRF 与鉴权均缺乏集成测试，直接导致本轮多处修复回归未被发现。

---

## 一、第一轮 20 项发现逐项源码核验矩阵

| 一轮编号 | 一轮问题摘要 | 核验结论 | 实码证据与残余 / 回归说明 |
| :---: | --- | :---: | --- |
| **B-01** | `FromSettings` 拒绝 PEM `PrivateKey` | **已修复** | `Modules/Payment/Provider.cs:39-48,104-137` 已允许 `PublicKey`/`PrivateKey` 含空白与 `\r`/`\n`/`\t` 并拒绝 NUL 等控制字符。但 `Modules/Payment` 仍无单元测试。 |
| **B-02** | 微信单号超 32 字节且缺请求头；支付宝非 UTC+8 | **已修复** | `PaymentOrderService.cs:45` 改为 27 字符 `po_`+24 hex；`WeChatPay.cs:109-110` 补 `Accept`/`User-Agent`；`Alipay.cs:116-117` 显式 UTC+8。注意旧库遗留 51 字符单号仍在途时微信查单仍会超长。 |
| **B-03** | `/api/pay/*` 绕过功能开关 | **部分修复** | 浏览/建单/收银台/支付已拦 404；但 `Result` 与 `ProviderReturn` 未查 `module.Installed`，关闭开关后仍会触发 PayPal `/capture` 扣款并签发查票必 404 的票据（见 **R2-H07**）。 |
| **B-04** | `appSchema.displayName` 缺失致崩溃跳 403 | **已修复** | `module-page.vue:24-85,224-232` 已兼容 `null`/缺失并改用页内错误重试态，前端测试已覆盖。 |
| **B-05** | Webhook SSRF 与 `PublicBase` Host 头投毒 | **部分修复 / 回归** | `PublicBase()` 已移除 Host 回退，Webhook 已加 `ConnectCallback` 私网拦截；但 `PaymentWebhookDispatcher.allowLoopback` 误用 `OR` 逻辑可被残留 `FrontEndUrl` 绕过（**R2-H05**），且 `PublicBase()` 为空时公开商品页点支付静默无响应（**R2-M04**）。 |
| **H-01** | 订单唯一约束、并发状态覆写与通知 500 | **部分修复 / 回归** | 新增部分唯一索引、`PayAsync` 原子认领与通知 `ON CONFLICT DO NOTHING`；但 `MarkPaidAsync` 仍无条件更新可覆写终态（**R2-H01**），`PayAsync` 断连取消不回滚致永久卡死 `PAYING`（**R2-H02**），迁移 005 对重复数据不兼容（**R2-M05**）。 |
| **H-02** | 金额/币种放行 `null`、迟到回调、微信/支付宝验签 | **部分修复** | 非空金额/币种校验、微信 fail-closed 与 `REFUND` 映射、支付宝查单 RSA2 验签已落地；但金额/币种不符与退款事件无告警日志（**R2-M07**），且 PayPal 未检 `capture.status`（**R2-B02**）、Stripe 异步支付被误标失败（**R2-H04**）。 |
| **H-03** | 票据覆盖、结果页无过期、重试作废 token | **部分修复** | 独立 `payment_tickets` 表与非 `PENDING` 重试拒绝已落地；但 `Result` 410 检查早于查单、`GET /result` 无界写票且无清理、`GET /checkout` 对 `PAID` 无时间窗限制（**R2-M01**）。 |
| **H-04** | 轮询漏无渠道 `PENDING`、503 误过期、PayPal 不 Capture | **引入阻断回归** | 无渠道订单过期与 `Unavailable` 不误过期已落地；但 `SyncOrderAsync` 对 PayPal 无条件触发 `/capture` 且吞 5xx（**R2-B02**），轮询循环无单笔异常隔离（**R2-M06**）。 |
| **H-05** | Session 膨胀、无冷却/限流、结果页死循环 | **部分修复 / 回归** | API 跳过 Session、新增限流、PayPal token 缓存、结果页停轮询、去管理端 `Authorization` 已落地；但 `UseRateLimiter` 在 `UseAuthorization` 之后致 401 爆破不限流（**R2-H06**），3 秒节流误杀 `confirm=true` 且无单飞锁（**R2-M03**），`/pay/*` 页面仍建 Session（**R2-L03**）。 |
| **H-06** | 绑定硬删、开放重定向、URL token、应用鉴权 | **部分修复 / 回归** | `PaymentAppAuthenticationHandler`、软停用、`Restrict` 外键、`no-store`/`no-referrer`、同源白名单已落地；但软停用导致已解绑提供商无法删除且下拉误导可改绑（**R2-H03**），`IsAllowedReturnUrl` 未复用 `RedirectUriPolicy` 且空 `RedirectUrls` 影响既有应用（**R2-M08**）。 |
| **M-01** | 订单查询与 Webhook 缺 `productPublicId`/`transactionId` | **已修复** | `OrderView` 与 Webhook 载荷已补充完整字段；仅迁移 005 未回填历史订单 `product_public_id`（**R2-M05**）。 |
| **M-02** | 渠道适配细节与 `MinorAmount` 截断 | **部分修复** | Stripe 密钥/模式校验、`MinorAmount` 严格解析、支付宝拒非 CNY、PayPal `PAYER_ACTION_REQUIRED` 已修复；但 Stripe `QueryAsync` 仍将异步支付标为 `FAILED`（**R2-H04**）。 |
| **M-03** | 超时倒挂、异常返 200 泄原文、缺长度校验 | **部分修复** | 超时放宽至 30s、支付路径模型校验返 400、异常返 500 脱敏、字段长度补齐；但 `UseExceptionHandler` 位置偏后（**R2-M07**），`/api/*` 仍被 SPA 兜底返 200 HTML（**R2-L03**），商品金额缺上限与 `Subject` 超渠道限制（**R2-L04**）。 |
| **M-04** | 收银台死循环、页签 URL、离线编辑、取消回跳 | **部分修复** | 显式继续支付、页签 `router.replace`、离线编辑非支付字段已落地；但 Stripe/PayPal `cancel_url` 未改致 `cancelled=1` 不可达，`FAILED/EXPIRED` 仍显支付按钮，Mode-1 带 `returnUrl` 仍显商品列表入口（**R2-M02**），离线编辑仍显原始数字 ID（**R2-L02**）。 |
| **M-05** | 删除引用保护、商品版本锁、订单索引 | **大部分已修复** | 删除引用保护与订单索引已落地；商品版本锁未实现（已知边界），搜索仍区分大小写（**R2-L04**），已解绑提供商删除被软停用误拦（**R2-H03**）。 |
| **M-06** | Webhook 退避/死信日志、多副本锁、退款边界 | **部分修复 / 回归** | 重试扩至 10 次并指数退避，文档明确退款边界；但批处理异常会永久阻断队列且停机消耗重试（**R2-H05**），退款/金额异常无告警日志（**R2-M07**）。 |
| **M-07** | 自动化测试盲区 | **仅前端补齐** | `interaction.test.mjs` 新增了有效前端回归用例；但 `Modules/Payment` 仍 **0 测试**，后端仅 3 个支付测试，且与修复记录描述不符（**R2-M09**）。 |
| **L-01** | 文档与 Compose / Healthcheck 同步 | **引入阻断回归** | 中英文 README、模块 README 与 Compose 配置已同步；但 `Modules/Payment/Dockerfile` 的 `HEALTHCHECK CMD-SHELL` 为非法语法直接导致镜像构建失败（**R2-B01**）。 |
| **L-02** | 内部令牌、前端协议校验、`qrcode` 拆包、`configured` 口径 | **基本修复** | 均已实现；但内部令牌误拦 `/health`（**R2-B01**），`product.vue` 的 `isHttpUrl` 在 `PublicBase()` 为空时令点击支付无反应（**R2-M04**）。 |

---

## 二、阻断级发现（Blocker）

### [R2-B01] `Modules/Payment/Dockerfile` `HEALTHCHECK` 使用非法 `CMD-SHELL` 语法致镜像无法构建；内部令牌中间件误拦 `/health`
- **分类**：第一轮修复引入回归（关联 L-01 / L-02）
- **位置**：
  - `Modules/Payment/Dockerfile:14-15`
  - `Modules/Payment/Program.cs:26-41`（全局中间件）
- **具体问题**：
  1. `Modules/Payment/Dockerfile:14-15`：
     ```dockerfile
     HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
         CMD-SHELL curl -fsS -H "X-Payment-Internal-Token: ${Payment__InternalToken:-}" http://127.0.0.1:8080/health || exit 1
     ```
     Dockerfile 规范中 `HEALTHCHECK` **仅支持 `CMD` 或 `NONE`**，`CMD-SHELL` 是 `docker-compose.yaml` 专用字段。在 Docker / BuildKit 中构建该镜像会直接语法报错失败（`Unknown type "CMD-SHELL" in HEALTHCHECK`）。
  2. `Modules/Payment/Program.cs:31-38` 对所有路径（包括 `GET /health`）强制校验 `X-Payment-Internal-Token`：
     - 即使将 `CMD-SHELL` 改为 `CMD`，每次健康检查都会在容器进程参数（`/proc/<pid>/cmdline`）中暴露 `Payment__InternalToken` 明文；
     - 在 Kubernetes / 外部容器编排器使用标准 HTTP `livenessProbe`/`readinessProbe` 访问 `/health`（不携带自定义密钥头）时，会持续返回 `401` 导致容器反复重启。
- **触发场景**：执行 `docker compose -f docker-compose.yaml -f docker-compose.payment.yaml --profile payment up -d --build payment` 或 `docker build Modules/Payment`；或配置 `Payment__InternalToken` 后通过外部探针检测 `/health`。
- **影响**：Docker 支付镜像构建 100% 阻断；配置内部令牌后标准健康探针失效且令牌在容器进程列表泄露。
- **建议修复**：
  1. 将 `Modules/Payment/Dockerfile:15` 的 `CMD-SHELL` 修正为 `CMD`（shell 形式下 `/bin/sh -c` 会展开环境变量）。
  2. `Modules/Payment/Program.cs` 豁免 `GET /health`（仅返回常量文本 `payment-v4`，无任何敏感信息），或保留认证但将 healthcheck 改为经 `curl -K -` 通过 stdin 传入 header，避免明文出现在进程命令行。

---

### [R2-B02] PayPal 轮询/查单对未批准订单无条件发起带固定 `PayPal-Request-Id` 的 `/capture` 且吞掉 5xx，同时未校验 `capture.status == COMPLETED`
- **分类**：第一轮修复引入回归 + 本轮新发现（关联 H-04 / H-02）
- **位置**：
  - `Services/PaymentOrderService.cs:314-315`（`SyncOrderAsync`）
  - `Modules/Payment/PayPal.cs:117-146`（`QueryAsync`）
  - `Modules/Payment/PayPal.cs:148-181`（`ConfirmAsync`）
- **具体问题**：
  1. `PaymentOrderService.SyncOrderAsync` 第 314-315 行对所有 PayPal 订单强制传入 `confirm = true`：
     ```csharp
     var (status, result) = await module.QueryAsync(provider.SubType, provider.PaymentInstance.Value,
         provider.PaymentSettings, reference, order.OrderNo, ct, confirm || provider.SubType == "PayPal");
     ```
  2. `PayPal.ConfirmAsync` 第 150-162 行调用 `QueryAsync` 后，**仅在 `current.Status == "PAID"` 时返回**；因为 `QueryAsync` 把 PayPal 的 `CREATED`、`PAYER_ACTION_REQUIRED`、`APPROVED` 全部折叠为 `"PENDING"`（甚至 `VOIDED` 折叠为 `"FAILED"`），导致 `ConfirmAsync` **无法区分订单是否已被买家批准（`APPROVED`）**，从而对每一个未批准（`CREATED`）甚至已作废（`VOIDED`）的 PayPal 订单，每 15 秒轮询及每次前端/应用查单都直接发送：
     `POST /v2/checkout/orders/{id}/capture` 且附带固定幂等头 `PayPal-Request-Id: capture-{OrderNo}`！
  3. 当 `/capture` 返回 500/503/429 等临时失败时，`ConfirmAsync` 第 160 行直接 `if (!response.IsSuccessStatusCode) return current;` 吞掉故障返回 `PENDING` 而非抛出 `HttpRequestException`（503 → `Unavailable`），导致满 24 小时的已批准订单被轮询误标为 `EXPIRED`。
  4. `QueryAsync:127` 与 `ConfirmAsync:164` 仅检查外层 Order 的 `status == "COMPLETED"`，**未校验 `purchase_units[0].payments.captures[0].status == "COMPLETED"`**。在 PayPal v2 API 中，Order 状态可以是 `COMPLETED` 而实际 Capture 为 `PENDING`（如 eCheck/风控审核）或 `DECLINED`。
- **触发场景**：任意 PayPal 订单创建后，买家停留在 PayPal 登录/确认页期间被后台 15 秒轮询或前端查单；或买家通过 eCheck 支付产生 `PENDING` Capture。
- **影响**：持续向 PayPal 轰炸无效 `/capture` 请求（必返 `422 ORDER_NOT_APPROVED`）并提前消耗/污染 `PayPal-Request-Id` 幂等键（可能导致买家真正批准后 capture 异常）；未实际入账的 `PENDING`/`DECLINED` capture 被系统误判为 `PAID` 触发履约；上游 5xx 时未触发 `Unavailable` 保护。
- **建议修复**：
  1. `PayPal.ConfirmAsync` 内部直接读取 PayPal Order 原始 `status`，**仅当 `status == "APPROVED"` 时才调用 `/capture`**；`VOIDED` 直接返回 `FAILED`，`CREATED`/`PAYER_ACTION_REQUIRED` 直接返回 `PENDING`。
  2. `/capture` 返回 5xx 或 429 时抛出 `HttpRequestException`（映射为 503 → `Unavailable`），不吞掉临时故障；仅对明确的 4xx 业务未批准返回 `PENDING`。
  3. `QueryAsync` 与 `ConfirmAsync` 仅当 `captures[0].status == "COMPLETED"` 时才返回 `"PAID"`；`captures[0].status == "PENDING"` 保持 `"PENDING"`，`DECLINED`/`FAILED` 返回 `"FAILED"`。

---

## 三、高危级发现（High）

### [R2-H01] `MarkPaidAsync` 仍无条件更新或并发令牌，竞态下可将 `EXPIRED` / `FAILED` 终态订单覆写回 `PAID`
- **分类**：第一轮修复不完整（关联 H-01 / H-02）
- **位置**：
  - `Services/PaymentOrderService.cs:340-356`（`MarkPaidAsync`）
  - `Controllers/PaymentController.cs:288-313`（`Notify`）
- **具体问题**：
  `MarkPaidAsync` 第 343 行仅检查内存中的 `order.Status`，随后直接修改实体并调用普通 `await db.SaveChangesAsync(ct)`。由于 `PaymentOrder` 未配置 PostgreSQL `xmin` 乐观并发令牌，生成的 SQL 为无状态前置条件的 `UPDATE payment_orders SET status = 'PAID', ... WHERE order_no = @p0`。
- **触发场景**：Webhook `Notify`（或 `SyncOrderAsync`）读取到 `Status = PAYING` 的订单；在其执行 `MarkPaidAsync` 写库前，后台轮询 `PollOnceAsync` 或另一线程的 `SyncOrderAsync` 通过 `ExecuteUpdateAsync` 将该订单更新为 `EXPIRED` 或 `FAILED`。随后 `MarkPaidAsync` 的 `SaveChangesAsync` 执行，无条件将数据库里的 `EXPIRED`/`FAILED` 覆盖回 `PAID`，并插入 `payment_notifications` 推送履约。
- **影响**：第一轮 H-01 / H-02 要求“终态订单不被迟到支付静默翻回 PAID”的保护在并发窗口下被绕过，已超时释放库存/关闭业务的订单仍会触发履约。
- **建议修复**：在事务中以条件更新执行状态流转（`WHERE order_no = @no AND status IN ('PENDING', 'PAYING')`），若受影响行数为 0 则重载订单：若已是 `PAID` 则仅幂等写入 `PaymentEvent`；若已是 `EXPIRED`/`FAILED`/`CANCELLED` 则抛出 `PaymentOrderException` 仅记录迟到事件与告警，绝不推送 `payment.succeeded`。

---

### [R2-H02] `PayAsync` 在客户端断连取消时跳过回滚，导致订单永久卡死在 `PAYING`（`ProviderReference == null`）
- **分类**：第一轮修复引入回归（关联 H-01）
- **位置**：
  - `Services/PaymentOrderService.cs:254-283`（`PayAsync`）
  - `Services/PaymentModule.cs:107`（`PostAsync`）
  - `Services/PaymentOrderPollingService.cs:46`（`PollOnceAsync`）
- **具体问题**：
  1. `PayAsync` 第 254-259 行先将订单原子更新为 `Status = PAYING, ProviderReference = null`，再调用最长 30 秒的 `module.CreateAsync(..., ct)`。
  2. `PaymentModule.PostAsync` 第 107 行仅捕获 `OperationCanceledException when (!ct.IsCancellationRequested)`。当买家点击支付后在渠道响应前关闭页面/切换网络导致 `HttpContext.RequestAborted` 取消时，`CreateAsync` 直接抛出 `OperationCanceledException`，**绕过第 279 行的 `Status -> Pending` 回滚逻辑**（且即使走到第 279 行，传入的仍是已取消的 `ct`）。
  3. 订单一旦停留在 `Status = PAYING && ProviderReference == null`：`PayAsync` 第 234 行永久返回 `409`（无法重付），`PaymentOrderPollingService` 第 46 行因 `ProviderReference == null` 永远跳过向渠道查单，直到 24 小时后才标记 `EXPIRED`。若支付服务此时其实已向 Stripe/WeChatPay/Alipay 建单成功，还会产生孤儿渠道会话。
- **触发场景**：弱网环境下买家点击支付后 2 秒内刷新或关闭页面，或核心进程在 `CreateAsync` 期间重启。
- **影响**：订单永久卡死不可支付（持续 409），用户体验中断且可能出现上游已建单、核心无记录的不一致。
- **建议修复**：
  1. `module.CreateAsync` 调用不应随浏览器断开立即中断（使用独立的超时 `CancellationToken`，如 30s），保证渠道结果能完整落库；若仍发生异常，必须在 `try/catch` 中使用 `CancellationToken.None` 执行状态回滚。
  2. 为 `PAYING && ProviderReference == null` 增加卡死恢复机制：超过短阈值（如 60 秒）后，对于以 `OrderNo` 为渠道单号的支付宝/微信先查单收敛，确认未建单或对 Stripe/PayPal 确认超时后恢复为 `PENDING` 或标记 `FAILED`。

---

### [R2-H03] `PaymentBinding` 软停用引发前后端契约矛盾：已解绑提供商永久无法删除，应用下拉误导可改绑其他应用
- **分类**：第一轮修复引入回归（关联 H-06 / M-05）
- **位置**：
  - `Controllers/PaymentController.cs:42,98`（`Providers` / `Delete`）
  - `Controllers/ApplicationController.cs:86-88,195-215,232`（`Options` / `Save` / `Delete`）
  - `web/src/views/managements/application/edit-application.vue:497`
- **具体问题**：
  1. **已解绑提供商永久无法删除**：应用解绑支付提供商时，`ApplicationController.Save:196-200` 将 `PaymentBinding.IsActive` 置为 `false`（保留记录）。随后 `PaymentController.Providers:42` 仅查 `where b.IsActive`，管理界面显示该提供商为「未绑定」。但管理员点击删除时，`PaymentController.Delete:98` 检查 `db.PaymentBindings.AnyAsync(b => b.ProviderId == id)`（未区分活跃状态及是否有历史订单/回调），始终返回 `409 请先解除应用绑定`！`ApplicationController.Delete:232` 同样禁止删除任何曾绑定过的零订单应用。
  2. **下拉框误导可改绑其他应用**：`ApplicationController.Options:86-88` 仅查 `where b.ProviderId == p.Id && b.IsActive`，因此曾绑定过应用 A 并已解绑的提供商 P 在应用 B 的编辑页中 `boundApplicationId == null`，下拉框显示为**可选**。管理员选择提交后，`Save:205-207` 才拒绝并返回「支付提供商已绑定其他应用，请刷新后重试」，刷新后依然显示可选，陷入死胡同。
  3. **解绑不校验商品引用**：`ApplicationController.Save` 软停用绑定时，未检查是否有上架中的 `PaymentProduct` 仍引用该 `ProviderId`，导致商品在公开页静默变为 0 可用支付方式。
- **触发场景**：管理员解绑任意测试/废弃支付提供商后尝试删除或绑定到另一应用。
- **影响**：配置管理出现不可逆死锁（永远删不掉“未绑定”的提供商），且前端 UI 提示与后端规则自相矛盾。
- **建议修复**：
  1. `ApplicationController.Options` 对 `boundApplicationId` 不应过滤 `b.IsActive`（与 `Save` 的“禁止改绑其他应用”规则保持一致），或在 UI 明确标识“曾绑定于应用 X（已停用，仅可重新绑定原应用）”。
  2. `PaymentController.Delete` 与 `ApplicationController.Delete`：若仅存在 `IsActive == false` 的绑定，且该提供商/应用**不存在任何 `PaymentOrders` 和 `PaymentEvents`**（或已过迟到回调保留期），应允许级联清理该停用绑定并删除；若存在历史订单/回调，则返回明确提示「存在历史支付绑定/交易记录，不可物理删除」而非误导性的「请先解除应用绑定」。
  3. 软停用绑定前校验是否存在启用中的商品引用，或给出明确阻断提示。

---

### [R2-H04] Stripe `QueryAsync` 将 `status=complete && payment_status=unpaid` 判为 `FAILED`，彻底破坏异步支付方式并与终态保护冲突
- **分类**：第一轮修复不完整（关联 M-02 / H-02）
- **位置**：
  - `Modules/Payment/Stripe.cs:88-93`（`QueryAsync`）
  - 对比 `Modules/Payment/Stripe.cs:37`（`VerifyAsync`）
- **具体问题**：
  第一轮 M-02 修复在 `Stripe.VerifyAsync` 补充了对 `checkout.session.async_payment_succeeded` 的识别，但 `Stripe.QueryAsync` 第 90-92 行仍保留了错误映射：
  ```csharp
  var state = paymentStatus == "paid" ? "PAID"
      : status == "expired" ? "EXPIRED"
      : paymentStatus == "unpaid" && status == "complete" ? "FAILED" : "PENDING";
  ```
  在 Stripe Checkout 规范中，当买家使用异步支付方式（如 SEPA Direct Debit、Boleto、Konbini、银行转账等）完成下单提交时，Session 状态会立刻变为 `status = "complete"` 且 `payment_status = "unpaid"`（表示结账表单已完成、资金待清算）。
- **触发场景**：买家使用 Stripe 异步支付方式提交后回跳 `/api/pay/provider-return/{orderNo}` 或触发后台 15 秒轮询。
- **影响**：`QueryAsync` 立即将订单更新为终态 `FAILED`；待资金清算完成后 Stripe 推送 `checkout.session.async_payment_succeeded`，被 H-02 的终态防翻转逻辑拒绝，**资金已扣但订单永久失败、永不履约**。
- **建议修复**：在 `Stripe.QueryAsync` 中将 `status == "complete" && paymentStatus == "unpaid"` 保持为 `"PENDING"`（同时处理 `paymentStatus == "no_payment_required"` 情况），仅在 `status == "expired"` 时返回 `"EXPIRED"`，由后续异步 Webhook（`async_payment_succeeded` / `async_payment_failed`）或 `PaymentIntent` 状态决定最终成败。

---

### [R2-H05] `PaymentWebhookDispatcher.allowLoopback` 逻辑存在生产误放行 SSRF 风险；批处理单次提交且未捕获异常可致毒消息永久阻断整个队列
- **分类**：第一轮修复引入回归 + 第一轮修复不完整（关联 B-05 / M-06）
- **位置**：
  - `Services/PaymentWebhook.cs:22-27`（`allowLoopback` 计算）
  - `Services/PaymentWebhook.cs:96-145`（`ProcessDue`）
- **具体问题**：
  1. **环回地址误放行**：
     ```csharp
     private readonly bool allowLoopback = configuration.GetValue("Payment:AllowLoopback", false)
         || IsLoopbackBase(configuration["Modules:Payment:PublicUrl"])
         || IsLoopbackBase(configuration["ServerStrings:FrontEndUrl"]);
     ```
     对比 `PaymentOrderService.PublicBase()`（优先 `Modules:Payment:PublicUrl`，为空才回退 `ServerStrings:FrontEndUrl`），此处把两者做了 **OR** 判断！若环境模板中 `ServerStrings:FrontEndUrl` 残留 `http://localhost:...`（或 `https://localhost:...`），即便生产显式设置了 `Modules:Payment:PublicUrl=https://pay.example.com`，`PaymentWebhookDispatcher` 仍会把 `allowLoopback` 置为 `true`，使 `ConnectSafeAsync` 放行 `127.0.0.1` / `::1`（攻击者可通过 `https://127.0.0.1:xxxx` 绕过 `IsPublicUrl` 并打到宿主机环回服务）。
  2. **毒消息永久阻断队列 + 批处理丢进度**：
     `ProcessDue` 一次拉取 20 条通知循环投递，循环结束后才执行一次 `await db.SaveChangesAsync(ct)`，且第 133 行仅捕获 `HttpRequestException | OperationCanceledException`。一旦第 `k` 条通知因历史脏 URL/非法头抛出 `InvalidOperationException` 或 `UriFormatException`：
     - 前 `k-1` 条已成功投递的通知 `DeliveredAt` 全部丢失，下次重复推送；
     - 第 `k` 条 `Attempts` 永不增加、`NextAttemptAt` 不推后，每轮都排在 `OrderBy(n => n.Id)` 队首并抛错，**永久卡死整个 Webhook 分发队列**。
  3. **停机误耗重试**：第 133 行捕获 `OperationCanceledException` 未附加 `when (!ct.IsCancellationRequested)`，服务优雅停机取消在途 HTTP 请求时会误算一次投递失败。
- **触发场景**：(1) 生产配置了 `Modules:Payment:PublicUrl` 但未清理 `ServerStrings:FrontEndUrl` 中的 localhost；(2) 库内出现任一条畸形通知 URL 或在批处理中途重启进程。
- **影响**：SSRF 防护被静默降级；单条坏消息导致全平台所有应用的支付成功通知永久积压。
- **建议修复**：
  1. `PaymentWebhookDispatcher` 复用 `PaymentOrderService.PublicBase()` 相同的单源优先级（更推荐仅依赖显式开关 `Payment:AllowLoopback` + `IHostEnvironment.IsDevelopment()`，生产默认绝不隐式推导）。
  2. `ProcessDue` 改为逐条 `try/catch`（捕获 `UriFormatException`/`InvalidOperationException` 等非取消异常并调用 `Fail`），仅在 `!ct.IsCancellationRequested` 时将 `OperationCanceledException` 记为超时失败，且逐条（或每条成功后立即）持久化状态，并复用带 `PooledConnectionLifetime` 的长生命周期 `SocketsHttpHandler`。

---

### [R2-H06] `UseRateLimiter()` 位于 `UseAuthorization()` 之后，`/api/payment/app/*` 未认证凭据爆破与 DB 查询完全绕过限流
- **分类**：第一轮修复不完整 / 本轮新发现（关联 H-05 / H-06）
- **位置**：
  - `Program.cs:200-222`（中间件顺序）
  - `Handler/PaymentAppAuthenticationHandler.cs:21-40`
  - `Controllers/PaymentAppController.cs:15-17`
- **具体问题**：
  `Program.cs` 中间件顺序为：
  `UseAuthentication()`（201 行）→ `UseAuthorization()`（202 行）→ `UseRateLimiter()`（222 行）。
  对于 `[Authorize(AuthenticationSchemes = "PaymentApp")]` 且 `[EnableRateLimiting("payment-app")]` 的 `/api/payment/app/*` 接口，携带错误或随机 Basic 凭据的请求在 `UseAuthorization()` 阶段就会触发 `PaymentAppAuthenticationHandler.HandleAuthenticateAsync()` 查询 PostgreSQL `application` 表，校验失败后立即由 `HandleChallengeAsync()` 返回 `401` 并短路管道，**根本不会执行到 `UseRateLimiter()`**！
- **触发场景**：攻击者并发高频向 `POST /api/payment/app/orders` 发送随机 `Authorization: Basic ...` 请求。
- **影响**：`payment-app` 的 120 次/分/IP 限流对未认证攻击者完全无效，既可无限制爆破应用 `ClientId:ClientSecret`，也可直接放大为对主库 `application` 表的高频查询 DoS。
- **建议修复**：对按 IP 分区的限流策略（`payment-app`、`payment-public`、`payment-notify`、`login`、`passwordChange`）提前到 `UseAuthentication()` 之前执行（或使用全局前置按 IP 限流 + 鉴权后再做按用户/应用的二级限流），确保 `userVerify` 等依赖 `httpContext.User` 的策略不受影响。

---

### [R2-H07] 支付开关关闭或未安装时，`/api/pay/provider-return` 与 `/result` 仍触发 PayPal 实盘 Capture 且签发查票必 404 的票据
- **分类**：第一轮修复不完整（关联 B-03）
- **位置**：
  - `Controllers/PaymentStoreController.cs:112-162`（`Result` / `ProviderReturn`）
  - `Controllers/PaymentAppController.cs:81-89`（`Ticket`）
- **具体问题**：
  1. `Result` 与 `ProviderReturn` 均未校验 `module.Installed`。
  2. 当管理员紧急关闭支付中心开关（`Enabled == false`）后：
     - `ProviderReturn`（160 行）与 `Result`（122 行）仍调用 `SyncOrderAsync`，由于 `SyncOrderAsync` 对 PayPal 强制 `confirm = true`，关闭开关后仍会主动调用 PayPal `/capture` **发起真实资金扣款**（违背关停止损语义）。
     - `Result`（129-131 行）对已支付 `APP_TICKET` 订单仍写入新票据并重定向买家到 `returnUrl?payment_ticket=...`，但此时应用后端调用 `POST /api/payment/app/tickets/query` 会因 `PaymentAppController.Enabled(ct)` 返回 `false` 而收到 **404**，导致整个在途收尾契约断裂。
- **触发场景**：管理员在有在途订单期间关闭支付中心开关。
- **影响**：紧急关停开关无法阻断 PayPal 扣款；`APP_TICKET` 在途订单出现“支付中心刚签票跳转、应用查票立刻 404”的履约失败。
- **建议修复**：
  1. `Result` 与 `ProviderReturn` 首先校验 `if (!module.Installed) return NotFound();`；当功能开关关闭时，禁止向渠道发起会触发扣款的 `ConfirmAsync`（仅做只读 `QueryAsync` 或仅依赖已落库状态与迟到 Webhook）。
  2. 若决定支持在途订单在关停后完成收敛，则 `PaymentAppController` 的只读查询端点（`GET /orders/{orderNo}` 与 `POST /tickets/query`）应对历史已有订单/有效票据保持只读可读（或同步在 `Result` 停止签票并提示联系商户），保持双端行为一致。

---

## 四、中危级发现（Medium）

### [R2-M01] `Result` 先检 410 再查单导致边界丢结果；`GET /result` 无界写票且缺清理任务；`GET /checkout` 对已支付订单永不过期
- **分类**：第一轮修复不完整 + 本轮新发现（关联 H-03）
- **位置**：
  - `Controllers/PaymentStoreController.cs:69,117-132`
  - `Services/PaymentOrderService.cs:380-390`
  - `HostServices/CleanExpiredTokenService.cs`
  - `Migrations/20261219000500_PaymentHardening.cs:22-29`
- **具体问题**：
  1. `Result` 第 117-122 行先判断 `order.Status != Paid && order.CheckoutTokenExpiresAt < DateTime.UtcNow` 返回 410，之后才调用 `SyncOrderAsync`。若买家在第 29 分钟完成支付、第 31 分钟回跳或扫码完成（Webhook 尚未到达），订单在库中仍是 `PAYING`，直接被拒 410 而不查单。
  2. `Result` 是 `GET` 接口，但第 129 行在每次命中 `PAID + APP_TICKET` 时都向 `payment_tickets` 插入新行并更新 `payment_orders.updated_at`。`checkout.vue:81` 扫码轮询也会先调一次 `/result` 产生废票再跳结果页产生第二张票；同时 `CleanExpiredTokenService` 未清理过期 `payment_tickets`，且 `payment_tickets` 无 `expires_at` 索引，表将无限膨胀。
  3. `Checkout`（第 69 行）仅在 `order.Status != Paid` 时校验过期，导致已支付订单的 `checkoutToken` 可永久调用 `GET /api/pay/checkout/{token}` 读取订单详情与 `returnUrl`/`state`。
- **建议修复**：
  1. `Result` 对 `PAYING` 订单在宽限窗口内（例如过期后 10 分钟内）先 `SyncOrderAsync` 再判断 410；`Checkout` 对 `PAID` 订单补充与 `Result` 一致的 `PaidAt` 30 分钟窗口校验。
  2. 扫码状态轮询改用不签票的只读状态字段（或仅在 `POST` / 显式 `?issueTicket=1` 时签票，或按 `(order_no)` 限制活动票据数量如最多 5 张），并在 `CleanExpiredTokenService` 定期删除 `expires_at < now` 的票据（补充 `ix_payment_tickets_expires_at` 索引）。

---

### [R2-M02] Stripe/PayPal `cancel_url` 未区分致前端 `cancelled=1` 不可达；`checkout.vue` 对 `FAILED`/`EXPIRED` 仍显支付按钮且 Mode-1 带 `returnUrl` 仍暴露商品列表入口
- **分类**：第一轮修复未生效 + 第一轮修复不完整（关联 M-04）
- **位置**：
  - `Modules/Payment/Stripe.cs:56`、`Modules/Payment/PayPal.cs:91`
  - `web/src/views/pay/checkout.vue:246-265`
  - `web/src/views/pay/result.vue:156-164`
  - `Controllers/PaymentStoreController.cs:102-103`
- **具体问题**：
  1. `Stripe.cs:56` 和 `PayPal.cs:91` 仍将 `cancel_url` 设为 `request.ReturnUrl`（即 `/api/pay/provider-return/{orderNo}?token=...`，固定重定向至 `/pay/result`），后端全链路**没有任何位置**会跳转到 `/pay/checkout?token=...&cancelled=1`，前端为 `cancelled=1` 编写的重付 UI 与提示在实际渠道取消时完全不可达。且即便手动访问 `cancelled=1`，`PayAsync:233-235` 对 `PAYING` 订单只会返回旧会话链接，无法真正换方式重付。
  2. `checkout.vue:250` 的 `showPayButton` 仅排除 `PAID` 和 `CANCELLED`，**遗漏了 `FAILED` 和 `EXPIRED`**。终态失败/过期订单依然展示可点击的「立即支付」主按钮，点击后后端 `PaymentStoreController.Pay:103` 返回 `409` 且提示误导性的「支付渠道暂不可用」。
  3. `checkout.vue:257-265` 和 `result.vue:156-164` 仅在 `mode === 'APP' && !hasReturn` 时隐藏「返回商品列表」。当模式一（`APP`）订单配置了 `returnUrl` 时，页面仍展示「返回商品列表」按钮，将第三方应用的买家引导至 AuthCenter 公共商品页，暴露其他应用商品。
- **建议修复**：
  1. 为 `CreateRequest` 增加 `CancelUrl`（指向 `/pay/checkout?token=...&cancelled=1`），并在 `Stripe`/`PayPal` 中使用。
  2. `checkout.vue` 的 `showPayButton` 排除 `['PAID', 'FAILED', 'EXPIRED', 'CANCELLED']`，`PaymentStoreController.Pay` 对 `409` 返回「订单状态已变更或已结束」。
  3. `checkout.vue` 与 `result.vue` 对所有 `mode === 'APP'` 订单一律隐藏「返回商品列表」按钮（有 `returnUrl` 时可展示「返回应用」按钮跳回 `returnUrl`）。

---

### [R2-M03] `SyncOrderAsync` 的 3 秒进程内节流会误拦 `confirm: true` 的渠道回跳与主动同步，且缺少并发单飞锁
- **分类**：第一轮修复引入回归（关联 H-05）
- **位置**：`Services/PaymentOrderService.cs:304-316`（`SyncOrderAsync`）
- **具体问题**：
  1. `LastSync` 不区分 `confirm` 参数：若后台轮询或前端查询刚在 1 秒前执行过查单，买家支付完成立刻回跳 `GET /api/pay/provider-return/{orderNo}`（`confirm: true`）或应用显式调用 `POST /api/payment/app/orders/{orderNo}/sync`（`confirm: true`），会被 `LastSync` 直接短路返回 `Throttled`，白白错过即时确认，必须等待下一轮轮询。
  2. `LastSync` 仅是时间检查而非单飞互斥锁（无按 `OrderNo` 的 `SemaphoreSlim`），同一毫秒并发到达的 20 个请求会同时通过 `TryGetValue` 并发击穿上游渠道 API。
- **建议修复**：当 `confirm == true` 时允许绕过 3 秒读冷却（或独立记录上次确认时间），并为同 `OrderNo` 增加进程内单飞合并/互斥锁避免并发重复调用上游。

---

### [R2-M04] `PublicBase()` 未配置时建单仍返回相对路径，导致公开商品页点「立即支付」静默无反应
- **分类**：第一轮修复引入回归（关联 B-05 / L-02）
- **位置**：
  - `Services/PaymentOrderService.cs:37-43`（`PublicBase` / `CheckoutUrl`）
  - `Controllers/PaymentStoreController.cs:55-58`（`CreateOrder`）
  - `Controllers/PaymentAppController.cs:46-52,100-107`
  - `web/src/views/pay/product.vue:59`
- **具体问题**：
  `appsettings.Production.json` 默认 `ServerStrings:FrontEndUrl` 为空字符串 `""`。当未设置 `Modules:Payment:PublicUrl` 和 `ServerStrings:FrontEndUrl` 时：
  - `CreateOrder` / `CreateAppOrder` / `Checkout` 不校验 `PublicBase()`，直接创建订单并返回相对路径 `checkoutUrl: "/pay/checkout?token=..."`；
  - `product.vue:59` 新增的 `if (order?.checkoutUrl && isHttpUrl(order.checkoutUrl))` 对相对路径返回 `false`，结果**订单已落库、HTTP 返回 200，但浏览器点击「立即支付」后毫无反馈**，且应用侧拿到的也是不可用的相对链接。
- **建议修复**：在建单阶段（`CreateAppOrder` / `CreateProductOrder` 或 `CheckoutUrl`）即校验 `IsPublicUrl(PublicBase(), out _)`，未配置公开基址时直接返回明确的 422/503 错误提示管理员配置 `Modules:Payment:PublicUrl`；同时 `product.vue` 若收到非法 `checkoutUrl` 应给出错误提示而非静默吞掉。

---

### [R2-M05] 迁移 005 对既有重复 `(application_id, app_order_no)` 数据升级会启动崩溃，且未回填 `product_public_id` 与清理废弃票据列
- **分类**：第一轮修复引入回归 / 本轮新发现（关联 H-01 / M-01 / H-03）
- **位置**：
  - `Migrations/20261219000500_PaymentHardening.cs:12-30`
  - `Program.cs:150`（启动自动 `db.Database.Migrate()`）
- **具体问题**：
  1. 迁移 004 创建的是普通非唯一索引 `ix_payment_orders_application_id_app_order_no`。若存量库中已存在重复的 `(application_id, app_order_no)`（正是 H-01 修复前可能产生的脏数据），升级执行迁移 005 的 `CREATE UNIQUE INDEX ux_payment_orders_application_id_app_order_no` 会报错回滚，导致服务启动崩溃。
  2. 迁移 005 新增 `payment_orders.product_public_id` 但未从 `payment_products` 回填历史 `CENTER` 订单数据，历史订单查单仍返回 `productPublicId: null`。
  3. `payment_tickets` 未建立指向 `payment_orders(order_no)` 的外键和 `expires_at` 索引；原 `payment_orders.ticket_hash` / `ticket_expires_at` 及其唯一索引成为不再使用的死列，也没有把升级前仍在 10 分钟有效期内的旧票据迁入 `payment_tickets`。
- **建议修复**：升级文档补充上线前重复单号检查 SQL（或在迁移中安全处理/校验）；补一条迁移或 SQL 回填 `product_public_id`、为 `payment_tickets` 增加 `expires_at` 索引与外键（`ON DELETE CASCADE`），并在确认无旧版回退需求后清理废弃 `ticket_hash`/`ticket_expires_at` 列。

---

### [R2-M06] `PaymentOrderPollingService` 缺少单笔异常隔离，单笔异常会中断整批并造成队头饥饿
- **分类**：本轮新发现（关联 H-04 / M-06）
- **位置**：`Services/PaymentOrderPollingService.cs:40-63`（`PollOnceAsync`）
- **具体问题**：
  `PollOnceAsync` 一次查询 20 条订单（且开启了 EF 变更跟踪）并在 `foreach` 中串行处理，循环内部没有 `try/catch`。如果第 1 条订单因特定异常（如某条记录的 `Provider` 异常、并发冲突或 DB 瞬时报错）抛异常，整轮 `PollOnceAsync` 立即中止，后 19 条订单全部未处理，且第 1 条订单的 `UpdatedAt` 没有推进，下一轮继续排在首位导致整个轮询队列队头饥饿；同时若前一条在 `SyncOrderAsync` 第 323 行修改 `order.TransactionId` 后抛错，该脏实体会残留在共享 `DbContext` 跟踪器中。
- **建议修复**：对每笔订单单独包裹 `try/catch` 并记录结构化错误日志，异常时仅推进该笔 `UpdatedAt`（或退避）并 `db.ChangeTracker.Clear()`，确保不影响后续订单；按单笔独立查询/清理跟踪态。

---

### [R2-M07] 金额/币种不符与退款/争议回调仍零告警日志；`UseExceptionHandler` 注册位置偏后无法兜底前置中间件异常
- **分类**：第一轮修复不完整（关联 H-02 / M-03 / M-06）
- **位置**：
  - `Controllers/PaymentController.cs:290-318`（`Notify`）
  - `Services/PaymentOrderService.cs:319-322`（`SyncOrderAsync`）
  - `Program.cs:200-226`
- **具体问题**：
  1. 当渠道返回 `Paid == true` 但金额或币种与订单不符，或渠道推送退款/争议通知（如 `charge.refunded`、`PAYMENT.CAPTURE.REFUNDED`、`TRADE_CLOSED`）时，`Notify` 与 `SyncOrderAsync` 均未写入任何 `Warning`/`Error` 日志（与 `Modules/Payment/README.md:35` 声称“核心侧保留事件记录与告警”不符），运维无法感知潜在金额篡改或退款工单。
  2. `Program.cs:226` 将 `app.UseExceptionHandler(o => { })` 放在管道最末端，只能捕获控制器 Endpoint 抛出的异常，无法捕获其前面的 `UseAuthentication`（例如 `PaymentAppAuthenticationHandler` 访问数据库失败或遇到重复 `ClientId`）、`UseAuthorization`、`UseSession`、`UseRateLimiter` 抛出的异常。
- **建议修复**：在金额/币种不符、提供商不匹配和退款/争议事件分支显式记录结构化 `LogWarning`/`LogError`（仅含脱敏 `OrderNo`/`EventId`/`EventType`/`Amount` 差值）；将 `app.UseExceptionHandler(o => { })` 移至管道最前部（`UseForwardedHeaders` 之后）。

---

### [R2-M08] `IsAllowedReturnUrl` 未复用 `RedirectUriPolicy`（含 `#fragment` 会破坏 `AppendQuery`），且复用 `RedirectUrls` 对既有空回调应用造成运维阻断
- **分类**：第一轮修复不完整 + 本轮新发现（关联 H-06）
- **位置**：
  - `Services/PaymentOrderService.cs:46-57,402-408`（`IsAllowedReturnUrl` / `AppendQuery`）
  - `Utils/RedirectUriPolicy.cs:32-64`
- **具体问题**：
  1. `IsAllowedReturnUrl` 未使用仓库已有的 `RedirectUriPolicy`：未做 `IdnHost` 归一化，未拒绝控制字符、反斜杠与 `#` 片段。若调用方传入含 `#` 的 `returnUrl`（例如 SPA hash 路由 `https://app.example.com/#/done`），`AppendQuery` 会生成 `https://app.example.com/#/done?payment_ticket=...`（甚至在已有查询参数时将 `payment_ticket` 塞进 `#fragment` 后），导致浏览器回跳服务端无法读取参数。
  2. 同源匹配使仅登记单一 OAuth 回调（如 `https://app.example.com/oauth/cb`）的应用放行该域名下任意路径（若同源存在开放跳转或共享托管多租户子路径，会扩大票据泄露面）。
  3. 运维影响：历史上未配置 OAuth `RedirectUrls` 的应用（如仅用 SAML `SamlRedirects` 或纯服务端 API 应用）升级后，所有带 `returnUrl` 的下单与商品保存均会被拒，需要明确的产品/运维迁移指引。
- **建议修复**：复用 `RedirectUriPolicy` 的严格 URL 解析逻辑并拒绝含 `#` / 控制字符 / 反斜杠的地址；在 `AppendQuery` 中正确处理（或拒绝）fragment；生产上线前建议为应用补充独立的支付回调白名单（至少支持精确路径或前缀），并在文档明确要求为使用支付的应用登记回调域名。

---

### [R2-M09] 自动化测试盲区仍未补齐且与修复记录描述不符：`Modules/Payment` 仍为 0 测试
- **分类**：第一轮修复未生效（关联 M-07）
- **位置**：
  - `Modules/Payment/`（0 个测试项目/用例）
  - `tests/AuthCenter.Tests/PaymentModuleTests.cs`（2 个用例）
  - `tests/AuthCenter.Tests/PaymentOrderTests.cs`（1 个用例）
  - `docs/payment-audit-fixes.md:36`
- **具体问题**：
  `docs/payment-audit-fixes.md` 声明“当前自动化测试已覆盖核心订单流程、渠道密钥/协议校验和前端交互”，但核查代码仓库发现：
  - **`Modules/Payment` 依然没有任何自动化测试**（`Provider.FromSettings`、`Stripe`、`PayPal`、`Alipay`、`WeChatPay`、`MinorAmount`、`RawProperty`、`VerifyResponse` 均 0 覆盖）；
  - `AuthCenter.Tests` 仅 3 个支付测试，完全未覆盖 `PaymentAppAuthenticationHandler`、`PaymentAppController`、`PaymentStoreController`、`PaymentOrderPollingService`、`PaymentWebhookDispatcher`（含 SSRF `IsBlocked`/`ConnectSafeAsync`）、`PaymentController.Notify`（含关联订单、金额不符、迟到回调、重复事件）、`ApplicationController` 软停用与离线编辑、以及迁移 005 升级。
- **影响**：本轮审计检出的 `R2-B02`、`R2-H01`~`R2-H07` 等绝大多数回归与缺陷，均落在测试盲区内。
- **建议修复**：为 `Modules/Payment` 建立独立 xUnit 测试项目（全量覆盖四渠道 PEM 校验、签名/验签、状态映射、金额解析、Token 缓存与 `Program.cs` 路由/内部令牌）；在 `AuthCenter.Tests` 补齐支付控制器、鉴权、轮询、Webhook SSRF 与并发竞态集成测试。

---

## 五、低危级发现（Low）

### [R2-L01] `Stripe.VerifyAsync` 对 `amount_total: null` 抛 400；`charge.succeeded` 未校验 `captured`
- **分类**：本轮新发现
- **位置**：`Modules/Payment/Stripe.cs:37-45`
- **具体问题**：Stripe 在 `checkout.session.expired` 等事件中可能返回 `"amount_total": null`，当前 `total.GetInt64()` 会抛 `InvalidOperationException` 使 `/verify` 返回 400（导致 Stripe 持续重试 3 天）；此外 `charge.succeeded` 未检查 `captured == true` 与 `paid == true`。
- **建议修复**：读取 `amount_total`/`amount_received`/`amount` 前先校验 `ValueKind == JsonValueKind.Number`；对 `charge.succeeded` 确认 `captured` 与 `paid` 为 `true`。

### [R2-L02] 支付服务离线时 `edit-application.vue` 仍显示原始数字 ID；`checkout.vue` 在 `DisplayName == ""` 时隐藏支付方式行
- **分类**：第一轮修复不完整 + 本轮新发现（关联 M-04）
- **位置**：`web/src/views/managements/application/edit-application.vue:88,496`、`Controllers/PaymentStoreController.cs:83`
- **具体问题**：支付开关开启但支付容器离线时，`edit-application.vue` 仍按 `canEditPayment` 过滤掉下拉中的支付提供商选项，导致已绑定提供商显示为裸数字 ID；`PaymentStoreController.Checkout:83` 使用 `provider?.DisplayName ?? provider?.Name`，因 `DisplayName` 落库为空串 `""` 而非 `null`，结果返回 `""` 使收银台不显示支付方式名称。
- **建议修复**：`edit-application.vue` 保留已绑定支付提供商的只读展示项（置灰禁用）；后端改为 `string.IsNullOrWhiteSpace(provider?.DisplayName) ? provider?.Name : provider.DisplayName`。

### [R2-L03] `/pay/*` 页面访问仍初始化 30 天 Redis Session；未匹配 `/api/*` 路径仍被 SPA 兜底返回 200 HTML
- **分类**：第一轮修复不完整（关联 H-05 / M-03）
- **位置**：`Program.cs:193-200,225`
- **具体问题**：`PaymentStatelessPath` 仅排除 `/api/pay` 而未排除前端页面路由 `/pay`，匿名用户打开 `/pay/products`、`/pay/checkout` 仍会为每个无 Cookie 访客写入 30 天 Redis Session；`app.MapFallbackToFile("index.html")` 仍会吞掉拼错的 `/api/payment/*`、`/api/pay/*` 路径返回 200 HTML。
- **建议修复**：将 `/pay` 加入 `PaymentStatelessPath`；增加 `app.Map("/api/{**slug}", () => Results.NotFound())`。

### [R2-L04] 订单搜索区分大小写、商品金额缺上限、`Subject` 长度超微信/PayPal 限制、`CreateOrderRequest.Description` 不可空
- **分类**：第一轮修复不完整 + 本轮新发现（关联 M-05 / M-03）
- **位置**：`Controllers/PaymentController.cs:204,245-248`、`Controllers/PaymentAppController.cs:21`、`Modules/Payment/WeChatPay.cs:68`、`Modules/Payment/PayPal.cs:82`
- **具体问题**：`PaymentController.Orders` 仍使用 `.Contains(term)`（PostgreSQL 区分大小写）；`ValidateProduct` 未设 `AmountMinor` 上限（`CreateAppOrder` 上限为 `9_999_999_999`）；`Subject` 允许 200 字符但微信 `description` 限 127 字节、PayPal `description` 限 127 字符，长标题下单会被上游拒绝；`CreateOrderRequest.Description` 声明为非空 `string`，调用方省略该 JSON 字段会触发模型校验 400。
- **建议修复**：搜索改用 `EF.Functions.ILike`；统一商品金额上限与安全截断/限制渠道 `description` 长度；将 `CreateOrderRequest.Description` 改为 `string?`。

### [R2-L05] `payment-notify` 全局 16 并发限流无来源隔离；Webhook 每批重建 `HttpClient` 且缺少部分边缘 IPv6 保留段封禁
- **分类**：本轮新发现（关联 B-05 / H-05 / M-06）
- **位置**：`Program.cs:121`、`Services/PaymentWebhook.cs:29-35,53-72,105`
- **具体问题**：`payment-notify` 16 并发槽位全局共享，攻击者若获知任一 PayPal `callbackId` 并发发送 16 个需耗时 10s 验签的伪造请求，可耗尽全站通知并发槽影响 Stripe/支付宝/微信正常回调；`PaymentWebhookDispatcher` 每轮 `ProcessDue` 新建并释放 `HttpClient` 造成连接池抖动；`IsBlocked` 未覆盖 NAT64（`64:ff9b::/96`）、6to4（`2002::/16`）、Teredo（`2001::/32`）和 `198.18.0.0/15`。
- **建议修复**：按 `callbackId` 或渠道/IP 拆分限流；将 `HttpClient` 提升为单例/复用 `SocketsHttpHandler`；补充边缘 IPv6/IPv4 保留网段拦截。

### [R2-L06] 配置键前缀不统一、README 回退语义未区分支付场景、PayPal 品牌名硬编码与死代码
- **分类**：第一轮修复不完整 + 本轮新发现（关联 L-01 / L-02）
- **位置**：`Services/PaymentOrderService.cs:30,39`、`Services/PaymentOrderPollingService.cs:12-13`、`Services/PaymentModule.cs:38-44`、`Modules/Payment/PayPal.cs:88`、`README.md:191`、`README_en.md:191`
- **具体问题**：核心配置同时混用 `Modules:Payment:*`（`Endpoint`/`PublicUrl`/`InternalToken`）与 `Payment:*`（`AllowLoopback`/`PollIntervalSeconds`/`UnpaidMaxAgeHours`），部署易配错；`README.md`/`README_en.md` 仍写 `ServerStrings:FrontEndUrl` 留空回退 `Scheme://Host`，未注明支付模块不再回退；`PayPal.cs:88` 仍硬编码 `brand_name = "HuiPass"`；`PaymentModule.ProvidersAsync` 已无调用方；`PaymentAppAuthenticationHandler` 401 响应缺少 `WWW-Authenticate: Basic` 头。
- **建议修复**：兼容并统一到 `Modules:Payment:*` 配置前缀；更新 README 说明；支持可配置 `brand_name` 或留空由商户后台决定；清理死代码。

---

## 六、仍未解决的审计边界评估（上线前必选 vs 可分期）

针对本轮已记录或客观存在的架构边界，按**真实资金上线风险**分级如下：

| 边界项 | 风险评估 | 上线前判定 | 建议动作 |
| --- | --- | :---: | --- |
| **控制器、后台轮询、Webhook 与 `Modules/Payment` 自动化测试** | 极高（本轮多处回归皆因测试缺失漏出） | **实盘前必须补齐** | 补齐 `Modules/Payment` 四渠道测试与核心控制器/并发/SSRF/轮询集成测试。 |
| **多副本分布式锁（轮询与 Webhook 投递）** | 高（多副本下会重复向渠道查单、PayPal 并发 capture、Webhook 重复推送） | **多副本部署前必须补齐**（单副本可暂缓但须在部署文档强制约束单副本） | 使用 PostgreSQL `FOR UPDATE SKIP LOCKED` 认领 `payment_notifications` 和轮询任务，或 `pg_try_advisory_lock`。 |
| **既有应用 `RedirectUrls` 为空导致回跳被拒** | 中高（升级后非 OIDC 应用支付直接不可用） | **上线前必须明确运维/产品策略** | 发布说明显式提示，或在应用编辑页补充独立的「支付回调白名单」配置项并支持精确路径。 |
| **退款 / 争议 / 关单接口** | 中高（财务对账与客服处理闭环） | **可分期实现，但实盘前必须补齐告警与人工 SOP** | 必须先补齐 **R2-M07** 的退款/争议事件告警日志与管理端过滤展示，并在运营手册明确商户后台人工退款流程。 |
| **商品写操作版本号乐观锁** | 中（关闭支付开关并发窗口内可能写入商品） | **建议实盘前补齐** | 参照 `PaymentController.Save` 在 `AddProduct`/`EditProduct`/`DeleteProduct` 落库前复核 `Version`。 |
| **应用支付凭据与 OIDC `ClientSecret` 隔离 + HMAC 防重放** | 中高（凭据泄露爆炸半径大，目前认证密钥可兼做资金建单与 Webhook 验签） | **生产大额实盘前强烈建议补齐**（对照 `docs/payment-security-plan.md`） | 为支付 API 拆出独立应用支付密钥与 Webhook 签名密钥，支持双密钥轮换。 |
| **PRG 会话替代 URL 携带 `checkoutToken` / `payment_ticket`** | 中（已有 `no-store`、`no-referrer` 与时间窗缓解，但访问日志/代理日志仍可能记录 URL 参数） | **可分期演进**（上线前确认反代日志脱敏 `token`/`payment_ticket` 查询参数） | 后续按 `docs/payment-modes-plan.md` 3.3 迁移至 PRG + HttpOnly 受限 Cookie。 |
| **支付宝沙箱模式** | 低–中（无沙箱时联调只能用生产 0.01 元实测） | **联调阶段建议补齐，非生产安全阻断** | 为 Alipay 配置项增加可选 `Environment`（`Live`/`Sandbox`，默认 `Live`）。 |

---

## 七、上线前优先行动清单

1. **立即修复（上线阻断）**：`R2-B01`（Dockerfile `CMD-SHELL` 改 `CMD` + `/health` 令牌豁免）→ `R2-B02`（PayPal 仅在 `APPROVED` 时 `/capture`、不吞 5xx、校验 `capture.status == COMPLETED`）。
2. **上线前必改（资金一致性与安全）**：`R2-H01`（`MarkPaidAsync` 事务条件更新）→ `R2-H02`（`PayAsync` 断连隔离与卡死恢复）→ `R2-H03`（软停用绑定删除与下拉契约修复）→ `R2-H04`（Stripe 异步支付 `QueryAsync` 保持 `PENDING`）→ `R2-H05`（`allowLoopback` 单源判定 + Webhook 逐条提交/异常隔离）→ `R2-H06`（按 IP 限流前移至鉴权前）→ `R2-H07`（关停开关禁 PayPal 扣款并统一票据行为）。
3. **上线前收敛（契约、升级与验证）**：`R2-M01`~`R2-M09`（尤其是迁移 005 重复数据防护、异常/金额不符/退款告警日志、Stripe/PayPal `cancel_url`、以及补齐 `Modules/Payment` 与核心控制器/轮询/SSRF 测试）。
