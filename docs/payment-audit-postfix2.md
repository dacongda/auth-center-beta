# AuthCenter 支付模块二次复核审计报告（Postfix Round 2）

- **审计对象**：`/mnt/d/source_code/many-test/AuthCenter/.agents/worktrees/dsh-d8068a6d-0fce`（针对 [payment-audit-postfix.md](./payment-audit-postfix.md) 修复后的最新工作区）
- **本轮实际变动核对**：经逐文件比对与时间戳核查，本轮修改涉及 6 个文件：`docker-compose.payment.yaml`、`Dockerfile`、`Services/PaymentOrderPollingService.cs`、`Services/PaymentOrderService.cs`、`Services/PaymentWebhook.cs`、`docs/payment-module.md`；`Services/PaymentSessions.cs`、`Services/PaymentBindingService.cs`、`Controllers/PaymentStoreController.cs`、`Modules/Payment/` 与测试文件未变更。未修改任何源码，未执行提交。

---

## 一、上线结论

> **上线结论：仍阻断上线（不通过，禁止接入真实资金）。**
>
> 本轮已扎实修复上一轮的两项部署阻断回归（**P-B01** Compose 重复 `volumes:` 与密钥卷误挂、**P-B02** 核心 `Dockerfile` `/app/keys` 权限）以及中危 **F-M01**（`PayAsync` 失败回滚清空动态 `ProviderId`）。
>
> 但核心状态机修复引入了一个**双面阻断级逻辑缺陷（F-B02 未解决 + 新引入 P-B03）**：`PaymentOrderPollingService.PollOnceAsync` 新增的 `o.Status == Paying && o.UpdatedAt <= cutoff` 条件因 `SyncOrderAsync` 每 15 秒刷新 `UpdatedAt` 而在正常运行时**永远不会触发（死代码）**，且在服务停机/关闭开关 ≥ 24 小时后恢复的首轮轮询中会**早于查单盲目将已扣款订单置为不可逆终态 `EXPIRED`**。此外，全部 4 项高危问题（**F-H01**、**F-H03**、**F-H04**、**F-H05**）仍未闭环。

---

## 二、本轮 6 项重点修复逐项核验

| 核验项 | 状态 | 位置与事实核验 |
| --- | :---: | --- |
| **1. Compose 合并配置与密钥隔离（P-B01）** | **已解决** | `docker-compose.payment.yaml:12-23` 已删除 `payment` 下的重复 `volumes:`，`authcenter-keys:/app/keys` 仅挂在 `hui-pass`，`payment-keys:/app/keys` 仅挂在 `payment`。实测 `docker compose -f docker-compose.yaml config` 与 `docker compose -f docker-compose.yaml -f docker-compose.payment.yaml --profile payment config` 均零错误通过，密钥卷完全隔离。 |
| **2. 核心密钥目录权限（P-B02）** | **已解决**（留低危加固项） | `Dockerfile:6-7` 已在 `USER app` 前执行 `mkdir -p /app/upload /app/keys && chown -R app:app /app/upload /app/keys`，新建命名卷 `authcenter-keys` 将继承 `app:app` 属主，不再报 `UnauthorizedAccessException`；`docs/payment-module.md:22` 已注明多副本需共享卷或外部密钥存储。低危遗留：未设 `chmod 700 /app/keys`（对比 `Modules/Payment/Dockerfile:11`）；基础 `docker-compose.yaml` 挂卷但未默认设置 `DataProtection__KeyDirectory=/app/keys`（仅 overlay 设置）。 |
| **3. `PAYING` 状态超期收敛（F-B02）** | **仍存在 + 新引入 Blocker（P-B03）** | `Services/PaymentOrderPollingService.cs:43-47` 新增 `o.Status == Paying && o.UpdatedAt <= cutoff` 存在双面阻断缺陷（详见第三节）：正常轮询下因 `SyncOrderAsync` 持续刷新 `UpdatedAt` 永不生效；停机/关开关 ≥ 24h 恢复时则会早于查单把已扣款订单误标为不可逆 `EXPIRED`。 |
| **4. `PayAsync` 回滚与动态 `ProviderId`（F-M01）** | **已解决**（留极小边界） | `Services/PaymentOrderService.cs:168, 200-237` 新增 `selectedAtCheckout = order.ProviderId == null`、`try/catch (HttpRequestException or OperationCanceledException)` 与 `ReleaseClaimAsync`，失败回滚时恢复 `Status = PENDING` 且仅当非预选渠道时清空 `ProviderId`/`ProviderChannel`。极小边界：`catch` 分支（第 216 行）未按重载后状态判断 `Paid` 直接返 503；`PollOnceAsync:38-41` 10 分钟孤儿释放未清空动态 `ProviderId` 且未对支付宝/微信先查单。 |
| **5. Webhook 5 次指数退避（F-H01）** | **仅部分缓解，仍存在（High）** | `Services/PaymentWebhook.cs:179-185` 改为 `Math.Min(120, 10 * (1 << Math.Min(Attempts - 1, 3)))`，实际退避序列为 `0s / +10s / +20s / +40s / +80s`，总重试窗口仅 **150 秒（2.5 分钟，含超时约 2 分 55 秒）**（上限 120s 从未触及），下游 3–5 分钟维护仍永久丢单且无后台重放；`ProcessDue:114-116` 多副本仍无锁并发重复投递。 |
| **6. 结果页先查单与 `PaymentSessions`** | **F-H02 保持已解决；F-H04 / P-M01 仍存在** | `Controllers/PaymentStoreController.cs` 与 `Services/PaymentSessions.cs` 本轮未改动：先查单再过期与 `CryptographicException` 捕获保持有效；但 `PaymentSessions.TicketAsync` 仍无 TTL 安全余量、仍隐式依赖调用方已跟踪实体、第 50 行超 30 分钟反向落入签发新票分支（**F-H04**）；结果页/回跳先查单仍无过期宽限上限（**P-M01**）。 |

---

## 三、当前阻断级发现（Blocker）

### [F-B02 + P-B03] 【仍存在 + 新引入】`PollOnceAsync` 以 `o.Status == Paying && o.UpdatedAt <= cutoff` 过期订单：正常运行时为死代码，停机恢复时将未经查单误过期已支付订单

- **状态**：**F-B02 仍存在** + **P-B03 新引入**
- **位置**：
  - `Services/PaymentOrderPollingService.cs:42-59`（`PollOnceAsync`）
  - `Services/PaymentOrderService.cs:238-244`（`SyncOrderAsync`）
  - `Modules/Payment/Alipay.cs:88`、`Modules/Payment/PayPal.cs:169`、`Modules/Payment/WeChatPay.cs:61`
- **具体分析**：
  1. **正常轮询运行时永远不会触发（`F-B02` 实际未修复）**：
     - `PollOnceAsync` 第 45 行判断条件是 `o.Status == PaymentOrderService.Paying && o.UpdatedAt <= cutoff`（`cutoff = now - 24h`）。
     - 但在第 53 行调用的 `SyncOrderAsync` 第 240–242 行中，每次查单**先执行** `SetProperty(o => o.UpdatedAt, now)` 抢占更新。
     - 对于支付宝弃单（`ACQ.TRADE_NOT_EXIST` 映射为 `"PENDING"`）、PayPal 3 小时后弃单（404 抛异常转 503 返回）、微信未扫码订单（无 `time_expire` 保持 `NOTPAY`），每 15 秒轮询都会把 `o.UpdatedAt` 刷新为当前时间。
     - 因此只要轮询任务正常运行，`o.UpdatedAt` 始终距当前时间仅十几秒，**`o.UpdatedAt <= now - 24h` 恒为 `false`**。弃单依旧永不过期，继续无限堆积拖垮 `Take(20)` 轮询队列，并永久锁死提供商/商品/应用的解绑与删除。
  2. **停机或关闭开关 ≥ 24 小时后恢复，将盲目误过期已支付订单（新引入 `P-B03`）**：
     - 若系统因维护/故障停机或关闭支付开关持续 ≥ `UnpaidMaxAgeHours`（默认 24 小时），在此期间已有 `PAYING` 订单在渠道完成扣款（或 Stripe SEPA/Boleto 异步支付结算完成，而渠道 Webhook 已错过重试期）。
     - 恢复后的**首次** `PollOnceAsync` 会先执行第 43–47 行的批量更新（在调用第 53 行 `SyncOrderAsync` 之前！），此时 `o.UpdatedAt <= cutoff` 为 `true`，直接将该订单置为终态 `EXPIRED`，**跳过渠道查单**。
     - 由于 `MarkPaidAsync` 仅允许 `PENDING/PAYING -> PAID`，订单一旦被误标 `EXPIRED` 便永久无法入账履约，直接造成资金与订单状态不一致。
  3. **为何不能简单改为 `o.CreatedAt <= cutoff` 放在第 45 行**：
     - 同样会发生在 `SyncOrderAsync` 之前（跳过查单）或在渠道短暂 5xx 不可用、Stripe 异步支付尚未结算（`status=complete, payment_status=unpaid`）时直接误标 `EXPIRED`。
- **建议修复**：
  1. 移除第 45 行对有 `ProviderReference` 的 `PAYING` 订单的本地盲目批量过期；
  2. 将 `PAYING` 超期收敛放入 `SyncOrderAsync` 拿到渠道**明确未支付响应**之后执行：仅当 `order.CreatedAt <= cutoff` 且渠道明确确认未支付（包括 `"PENDING"`、支付宝 `40004`/`ACQ.TRADE_NOT_EXIST`、PayPal 404 `RESOURCE_NOT_FOUND`；排除 5xx/超时与 Stripe 异步待结算状态）时，原子更新为 `EXPIRED`；
  3. 同时在 `Alipay.CreateAsync` 与 `WeChatPay.CreateAsync` 传入与超期策略对齐的 `time_expire`，并为该路径补充自动化集成测试。

---

## 四、剩余未闭环高危发现（High，共 4 项）

以下 4 项高危发现本轮未修改或仅部分缓解，依然全部存在：

1. **[F-H01]（High，仅部分缓解）Webhook 退避总窗口仅 2.5 分钟且多副本无锁重复投递**
   - `Services/PaymentWebhook.cs:21, 114-116, 179-185`：5 次退避窗口为 `0s / 10s / 30s / 70s / 150s`（2.5 分钟），无法扛过下游 3–5 分钟以上发版/故障，且无后台查看失败通知和手动重放；`ProcessDue` 仍为无锁 `SELECT ... Take(20)`，与 `docs/payment-module.md:22` 提到的多副本部署直接冲突。
   - **修复方向**：扩展至 8–10 次长窗口指数退避（覆盖数小时，独立于结果页 2 分钟等待）+ PostgreSQL `FOR UPDATE SKIP LOCKED` 或原子推进 `next_attempt_at` 抢占。
2. **[F-H03]（High，仍存在）`PaymentBindingService.ChangeAsync` 无在途即硬删绑定破坏历史退款/争议回调，并存在下架商品跨应用锁死删除**
   - `Services/PaymentBindingService.cs:29-56`、`Controllers/PaymentController.cs:96, 260-264`：无改动；同时与 `docs/payment-module.md:10` 依然直接相反。
3. **[F-H04]（High，仍存在）`PaymentSessions.TicketAsync` 复用旧票据无 TTL 安全余量、隐式依赖跟踪态，且 30 分钟边界判断反向**
   - `Services/PaymentSessions.cs:41-69`：无改动。
4. **[F-H05]（High，仍存在）支付测试覆盖严重不足（后端 6/303，`Modules/Payment` 0 测试）**
   - 本轮 `PaymentOrderPollingService.cs:45` 的 `UpdatedAt <= cutoff` 死代码与停机误过期 bug 在 303 测试全绿的情况下直接逃逸，再次印证缺乏轮询/状态机/Webhook/`Modules/Payment` 集成测试的盲区风险。

---

## 五、剩余中/低危摘要

- **Medium（6 项仍存在，原 `F-M01` 已解决）**：`P-M01`（先查单缺过期宽限上限）、`F-M02`（`?cancelled=1` 契约矛盾）、`F-M03`（`Pay` 409/410 误报文案与 `Result`/`ProviderReturn` 未检 `module.Installed`）、`F-M04`（支付宝 `subject` 截断、微信 `amount.total` 判类型、`Modules/Payment/Program.cs` 空引用、Webhook IPv6 保留段与 `PooledConnectionLifetime`）、`F-M05`（`payment_tickets.expires_at` 缺索引、005 去重优先级、006 `Down()` 缩长）、`F-M06`（`docs/payment-module.md:10, 18, 20` 仍有 2 处核心矛盾与 1 处字段滞后）。
- **Low（5 项仍存在 + 2 项本轮微瑕）**：`F-L01`（含无关改动 `user.vue:294` 与死代码）、`F-L02`–`F-L05`；另 `Dockerfile` 建议补 `chmod 700 /app/keys`、`docker-compose.yaml` 建议默认设 `DataProtection__KeyDirectory=/app/keys`、`PayAsync` `catch` 分支重载后按状态返回 `CurrentPayment(order)`。

---

## 六、上线放行前最小必改清单（解除阻断）

1. **修复 `F-B02` / `P-B03`（Blocker）**：删除 `PollOnceAsync` 对 `PAYING` 的盲目 `UpdatedAt <= cutoff` 过期，改为在 `SyncOrderAsync` 收到渠道明确未支付响应（含支付宝 `ACQ.TRADE_NOT_EXIST`、PayPal 404，排除 5xx/超时与 Stripe 异步待结算）且 `CreatedAt <= cutoff` 后原子置 `EXPIRED`，并补充轮询集成测试。
2. **修复 `F-H01`（High）**：拉长 Webhook 指数退避总窗口（建议 8–10 次覆盖数小时）并在 `ProcessDue` 增加多副本并发认领锁。
3. **修复 `F-H03`（High）**：历史已支付订单绑定软停用不硬删、同应用重绑保留 `CallbackId`、解绑校验覆盖下架商品。
4. **修复 `F-H04`（High）**：`TicketAsync` 复用增加 TTL 余量（如 ≥ 2 分钟）、修正 30 分钟超时拒签逻辑并显式持久化 `ticket_token`。
5. **补齐 `F-H05`（High）**：为 `Modules/Payment` 与核心轮询/Webhook/控制器/迁移补齐自动化测试。
