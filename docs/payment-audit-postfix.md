# AuthCenter 支付模块修复后最终复核审计报告

- **审计对象**：`/mnt/d/source_code/many-test/AuthCenter/.agents/worktrees/dsh-d8068a6d-0fce`（“支付模块精简和问题修复”完成后的当前工作区真实源码、迁移、Compose/Dockerfile、测试与文档）
- **对比基线**：[payment-audit-final.md](./payment-audit-final.md)（此前 18 项发现：`F-B01`–`F-B02`、`F-H01`–`F-H05`、`F-M01`–`F-M06`、`F-L01`–`F-L05`）
- **审计方式**：逐行复核核心后端（`Program.cs`、`Dockerfile`、`docker-compose*.yaml`、`Services/Payment*.cs`、`Controllers/Payment*.cs`、`Controllers/ApplicationController.cs`、`Controllers/ProviderController.cs`、`Controllers/SystemFeaturesController.cs`、`Handler/`、`Models/`、`Data/`）、迁移与快照（`000`–`006`、`AuthCenterDbContextModelSnapshot.cs`）、独立支付服务（`Modules/Payment/`）、前端（`web/src/views/pay/`、`web/src/views/system/`、`web/src/views/managements/`、`web/src/api/client.ts`、`web/src/locales/`）、测试文件及文档，并执行只读校验（`docker compose config`、测试清点）。未修改任何源码，未执行提交。

---

## 一、上线结论与总览

> **上线结论：不通过（阻塞，禁止合并上线与接入真实资金）。**
>
> 本轮修复仅完全解决了原 18 项中的 **1 项（`F-H02`）**、部分缓解了 **3 项（`F-B01`、`F-B02`、`F-M06`）**，其余 **14 项完全未动**；更严重的是，为修复 `F-B01` 所做的 Compose 与密钥目录改动新引入了 **2 项阻断级部署回归（`P-B01`、`P-B02`）**——当前 `docker-compose.payment.yaml` 存在重复 `volumes:` 键，实测 `docker compose config` 直接解析失败无法启动；且核心 `Dockerfile` 以 `USER app` 运行却未创建/授权 `/app/keys`，挂载新卷写入密钥环必然触发权限拒绝。叠加仍未解决的支付宝/PayPal 弃单永久滞留 `PAYING`（`F-B02`）以及 Webhook 40 秒短窗与多副本无锁（`F-H01`），当前状态无法上线。

### 1. 原 18 项发现复核追踪表

| 原编号 | 原级别 | 当前状态 | 复核结论摘要 |
| :---: | :---: | :---: | :--- |
| **F-B01** | Blocker | **部分解决 + 新引入阻断回归（P-B01 / P-B02）** | `Program.cs` 已支持 `DataProtection:KeyDirectory`，`PaymentSessions` 已捕获 `CryptographicException` 防 500；但 `docker-compose.payment.yaml` 重复 `volumes:` 导致 Compose 无法解析（**P-B01**），且根 `Dockerfile` 未建/授权 `/app/keys` 导致 `USER app` 写密钥权限拒绝（**P-B02**），多副本仍未共享密钥。 |
| **F-B02** | Blocker | **仍存在（仅部分缓解）** | 已新增 `PAYING && ProviderReference == null` 10 分钟释放；但**已受理 `PAYING` 弃单仍永不过期**（支付宝 `ACQ.TRADE_NOT_EXIST`、PayPal 404、微信无 `time_expire`），长期堆积会拖垮轮询队列并永久锁死解绑/删除。 |
| **F-H01** | High | **仍存在** | `PaymentWebhook.cs` 仍为 5 次 × 固定 10 秒（总窗口 ~40–65 秒），多副本仍无锁重复投递。 |
| **F-H02** | High | **已解决**（衍生 **P-M01**） | `Checkout`、`Result`、`ProviderReturn` 均已改为先 `SyncOrderAsync` 再 `IsExpired`，30 分钟边界 410 已修复；但未设宽限上限，衍生过期令牌可无限触发上游查单（**P-M01**）。 |
| **F-H03** | High | **仍存在** | `PaymentBindingService.ChangeAsync` 无在途订单仍硬删绑定（历史退款/争议回调 404）、同应用重绑静默换 `CallbackId`、下架商品可跨应用锁死 `PaymentController.Delete`。 |
| **F-H04** | High | **仍存在** | `PaymentSessions.TicketAsync` 复用旧票据仍无 TTL 余量、仍隐式依赖调用方已跟踪实体；另 `PaidAt > UtcNow - 30m` 条件超时未拒签反而签发新票。 |
| **F-H05** | High | **仍存在** | 后端 303 例中仍仅 6 例涉支付（5 例 opt-in `[PostgresFact]`），`Modules/Payment` 仍为 0 测试，关键链路与 Compose/容器权限无回归门禁。 |
| **F-M01** | Medium | **仍存在** | `PayAsync` 失败回滚（及 `PollOnceAsync` 10 分钟释放）仍未清空动态选中的 `ProviderId`/`ProviderChannel`。 |
| **F-M02** | Medium | **仍存在** | `?cancelled=1` 仍虚报“订单已取消”、提示“可重选支付方式”并同时展示“继续前往支付”与“重新支付”双按钮。 |
| **F-M03** | Medium | **仍存在** | `PaymentStoreController.Pay` 对 `400`/`409`/`410` 仍误报“支付渠道暂不可用”；`Result`/`ProviderReturn` 未校验 `module.Installed`。 |
| **F-M04** | Medium | **仍存在** | 支付宝 `subject` 未截断 256 字节、微信 `amount.total` 未判数字类型、`Modules/Payment/Program.cs` 未判空 `Create`/`Query`、Webhook 漏封 6to4 等 IPv6 段且缺 `PooledConnectionLifetime`。 |
| **F-M05** | Medium | **仍存在** | `payment_tickets` 缺 `expires_at` 索引、005 去重未优先保留 `PAID`、006 `Down()` 缩回 `varchar(2000)` 遇长 URL 失败。 |
| **F-M06** | Medium | **仍存在（部分解决）** | `docs/payment-module.md` 已修正 3 处，但第 10 行绑定/改绑规则、第 18 行回调白名单规则仍与实码相反，第 20 行未列 `BuyerId`/`TransactionId`，第 22 行与已损坏的 Compose 冲突。 |
| **F-L01** | Low | **仍存在** | 工作区仍混入无关改动 `user.vue:294`；`PaymentModule.ProvidersAsync` 死代码、`PaymentOrderTests.cs` 6 条多余 `using`、匿名接口冗余字段与 `Sessions` 转发属性均未清理。 |
| **F-L02** | Low | **仍存在** | `GlobalExceptionHandler` 全局改 HTTP 500 脱敏，影响范围超出支付模块。 |
| **F-L03** | Low | **仍存在** | `payment-notify` 仍全局 16 并发无来源隔离；`PaymentAppAuthenticationHandler` 401 缺 `WWW-Authenticate: Basic`。 |
| **F-L04** | Low | **仍存在** | `SyncOrderAsync` `confirm == true` 与轮询可并发重叠；前后端零小数币种差 `UYI`/`XPF`；轮询未变状态刷新 `UpdatedAt` 污染审计时间。 |
| **F-L05** | Low | **仍存在** | 退款/争议/关单 API、复用 OIDC `ClientSecret`、反代日志 URL 令牌脱敏、支付宝沙箱开关、`DeleteProduct` 缺版本与事务。 |

### 2. 当前未闭环问题级别分布

| 严重级别 | 当前未闭环总数 | 仍存在（含部分缓解） | 新引入 | 已解决 |
| --- | :---: | :---: | :---: | :---: |
| **Blocker（阻断）** | **3** | 1（`F-B02`） | 2（`P-B01`、`P-B02`） | 0（`F-B01` 部分解决但被新回归阻断） |
| **High（高危）** | **4** | 4（`F-H01`、`F-H03`、`F-H04`、`F-H05`） | 0 | 1（`F-H02`） |
| **Medium（中危）** | **7** | 6（`F-M01`–`F-M06`） | 1（`P-M01`） | 0 |
| **Low（低危）** | **5** | 5（`F-L01`–`F-L05`） | 0 | 0 |
| **合计** | **19** | **16** | **3** | **1** |

---

## 二、八大重点审计维度核验结果

| 审查维度 | 核验结果 | 核心事实 |
| --- | :---: | :--- |
| **1. DataProtection 与 PaymentSessions** | **不通过（Blocker）** | `Program.cs` 与 `PaymentSessions` 的 `CryptographicException` 捕获已落位（不再 500），单行 `FOR UPDATE` 无死锁且跨应用票据查询已隔离；但 Compose overlay 因重复 `volumes:` 无法启动（**P-B01**），核心 `Dockerfile` 缺少 `/app/keys` 权限配置致 `USER app` 写盘失败（**P-B02**），多副本仍无法通过本地文件卷共享密钥；`TicketAsync` 仍缺 TTL 余量与显式持久化（**F-H04**）。 |
| **2. 资金原子性（`MarkPaidAsync`）** | **通过** | 单事务内以 `WHERE status IN ('PENDING','PAYING')` 原子翻转状态，仅 `changed == 1` 时写入 `PaymentNotification`，与 `PaymentEvent` 一并提交，提交成功后才 `webhookQueue.Signal()`；事务回滚不破坏外部已扣款后续收敛（通知重推/轮询可补齐），重复/并发/迟到回调均不会翻转终态或重复通知。 |
| **3. 状态机与轮询队列** | **不通过（Blocker）** | 10 分钟释放 `PAYING && ProviderReference == null` 已加，但未清动态 `ProviderId` 且未对支付宝/微信先查单；已受理 `PAYING` 弃单仍永不过期（**F-B02**）。单笔状态未变时 `SyncOrderAsync` 先刷新 `UpdatedAt = now` 使订单回队尾，短期不会队头阻塞，但 **F-B02 导致弃单无限累积后，`Take(20)` 轮询队列将被僵尸单严重饿死**。结果页先查单修复了 **F-H02**，但缺少过期宽限上限（**P-M01**）。 |
| **4. Webhook 投递与安全** | **不通过（High）** | 持久化表重启可恢复、应用删除与毒消息可隔离终止、HMAC 签名与 DNS Rebinding 直连防护有效；但 5 次 × 10 秒固定窗口（40–65 秒）过短且多副本无锁重复投递（**F-H01**），SSRF 漏封 `2002::/16` 等 IPv6 段且缺 `PooledConnectionLifetime`（**F-M04**）。 |
| **5. 绑定生命周期与删除保护** | **不通过（High）** | 离线编辑与组织管理员权限隔离扎实（`ApplicationController.Save/Delete` 与 `edit-application.vue`）；但 `PaymentBindingService.ChangeAsync` 无在途即硬删破坏历史退款/争议回调、同应用重绑换 `CallbackId`、下架商品跨应用锁死删除提供商（**F-H03**）。 |
| **6. 迁移 005/006 与快照** | **有条件通过（Medium）** | 000–006 顺序、旧票据迁移、`provider_redirect_url` 改 `text`、`AuthCenterDbContextModelSnapshot.cs` 与 `DbContext` 完全一致；仍存在 `payment_tickets` 缺 `expires_at` 索引、005 去重未优先保 `PAID`、006 `Down()` 缩回 `varchar(2000)` 失败（**F-M05**）。 |
| **7. 前后端契约** | **基本通过（Medium）** | `BuyerId`、`TransactionId`、`use-payment-orders.ts` 分页/搜索、`notificationTimedOut` 超时手动返回、仅 `CENTER` 返回商品列表、票据查询与鉴权均已对齐；仍存在 `?cancelled=1` 矛盾（**F-M02**）与 `Pay` 409/410 误报文案（**F-M03**）。 |
| **8. 精简质量与测试真实性** | **不通过（High）** | 303/74 数量结构真实，但后端仅 **6/303** 涉支付且 `Modules/Payment` 为 **0 测试**（**F-H05**）；`docs/payment-module.md` 仍有 2 处核心矛盾（**F-M06**）；无关改动 `user.vue` 与多处死代码仍未清理（**F-L01**）。 |

---

## 三、阻断级发现（Blocker）

### [P-B01] 【新引入 / 关联 F-B01】`docker-compose.payment.yaml` 存在重复 `volumes:` 键导致 Compose 无法解析启动，且误将核心密钥卷挂入支付容器

- **状态**：**新引入**（修复 `F-B01` 时引入）
- **位置**：`docker-compose.payment.yaml:13-43`（`payment` 服务第 19 行与第 38 行）
- **实测证据**：执行 `docker compose -f docker-compose.yaml -f docker-compose.payment.yaml config` 直接报错退出：
  ```text
  failed to parse .../docker-compose.payment.yaml: yaml: construct errors: line 2: line 38: mapping key "volumes" already defined at line 19
  ```
- **具体问题**：
  1. `payment` 服务在第 19–20 行声明了 `volumes: - payment-keys:/app/keys`，在第 38–39 行又重复声明了 `volumes: - authcenter-keys:/app/keys`。现代 Docker Compose（v2）直接拒绝解析重复键，导致 `docs/payment-module.md` 提供的所有生产部署命令全部失败。
  2. 即使在宽松 YAML 解析器中被覆盖，结果是将核心的 `authcenter-keys` 卷挂载到 `payment` 容器的 `/app/keys`，使两个进程共享同一套 Data Protection 主密钥文件——直接违背 `Modules/Payment/README.md:27`“支付服务独占……核心不得挂载”的隔离设计。
- **建议修复**：删除 `docker-compose.payment.yaml` 第 38–39 行 `payment` 下的重复 `volumes`（`authcenter-keys` 已在 `docker-compose.yaml` 中挂载给 `hui-pass`），并在 CI 增加 `docker compose -f docker-compose.yaml -f docker-compose.payment.yaml --profile payment config >/dev/null` 校验。

---

### [P-B02] 【新引入 / 关联 F-B01】核心 `Dockerfile` 未创建/授权 `/app/keys` 致 `USER app` 写密钥环权限拒绝，且文件卷方案不具备多副本一致性

- **状态**：**新引入**（`F-B01` 修复不完整引入的运行时阻断）
- **位置**：
  - `Dockerfile:6-7`（仅 `mkdir -p /app/upload && chown app:app /app/upload`，随后切换 `USER app`）
  - 对比 `Modules/Payment/Dockerfile:11`（显式执行 `mkdir /app/keys && chown app:app /app/keys && chmod 700 /app/keys`）
  - `docker-compose.yaml:9-13`（挂载了 `authcenter-keys:/app/keys`，但未配置 `DataProtection__KeyDirectory=/app/keys`，仅 `docker-compose.payment.yaml:8` 配置了该环境变量）
  - `Program.cs:18-20`（`PersistKeysToFileSystem`）
- **具体问题**：
  1. 核心镜像 `Dockerfile` 切换为非特权用户 `USER app`（UID 1654）运行，且镜像内不存在 `/app/keys`。当生产 Compose 挂载新建命名卷 `authcenter-keys:/app/keys` 时，Docker 默认以 `root:root`（`0755`）初始化该挂载点。当 `hui-pass` 收到首笔建单或签票请求、ASP.NET Core Data Protection 尝试在 `/app/keys` 生成密钥 XML 时，会抛出 `UnauthorizedAccessException`（Permission denied）。
  2. 仅运行 `docker-compose.yaml` 时，尽管挂载了 `authcenter-keys:/app/keys`，但未设置 `DataProtection__KeyDirectory=/app/keys`，密钥仍写入容器可写层并在重建时丢失。
  3. 即使单副本权限修好，本地 Docker 卷 `PersistKeysToFileSystem` 在多副本/跨主机部署下仍各自维护独立密钥环，副本间无法互相解封 `CheckoutToken` 与 `TicketToken`——而核心进程在 `Program.cs:26` 已强依赖共享 Redis（`AddAuthCenterRedis`）。
- **建议修复**：
  1. 在核心 `Dockerfile` 补齐 `mkdir -p /app/upload /app/keys && chown app:app /app/upload /app/keys && chmod 700 /app/keys`，并在 `docker-compose.yaml` 的 `hui-pass` 环境变量中默认设置 `DataProtection__KeyDirectory=/app/keys`；
  2. 生产多副本推荐将核心 Data Protection 密钥持久化到已强依赖的 Redis（`PersistKeysToStackExchangeRedis`）或明确要求共享持久化卷（RWX）并在文档注明单副本限制。

---

### [F-B02] 【仍存在（仅部分缓解）】已受理 `PAYING` 订单仍永不过期，支付宝/PayPal/微信弃单将永久滞留并饿死轮询队列、锁死解绑与删除

- **状态**：**仍存在**（仅补齐了 `PAYING && ProviderReference == null` 10 分钟释放）
- **位置**：
  - `Services/PaymentOrderPollingService.cs:37-51`（`PollOnceAsync`）
  - `Services/PaymentOrderService.cs:224-251`（`SyncOrderAsync`）
  - `Modules/Payment/Alipay.cs:88`（`QueryAsync`）
  - `Modules/Payment/PayPal.cs:169`（`FetchOrderAsync`）
  - `Modules/Payment/WeChatPay.cs:61`（`CreateAsync`）
  - `Services/PaymentBindingService.cs:9-10`（`OpenOrders`）
- **具体问题**：
  1. `PollOnceAsync:42-46` 仍只对 `Status == PENDING && ProviderReference == null && CreatedAt <= cutoff` 执行过期，对 `Status == PAYING && ProviderReference != null` 订单**完全没有超期收敛逻辑**。
  2. 真实渠道下弃单永远不会返回终态：
     - **支付宝**：未登录收银台弃单查询恒返 `40004`（`ACQ.TRADE_NOT_EXIST`），`Alipay.cs:88` 将所有 `code != "10000"` 映射为 `"PENDING"`。
     - **PayPal**：未批准订单约 3 小时在 PayPal 侧失效，之后 `GET /v2/checkout/orders/{id}` 返回 HTTP 404，`PayPal.FetchOrderAsync:169` 调用 `EnsureSuccessStatusCode()` 抛异常 → 503 → `SyncOrderAsync` 打日志跳过。
     - **微信支付**：`WeChatPay.CreateAsync` 未传 `time_expire`，未扫码订单长期保持 `NOTPAY`（`"PENDING"`）。
  3. **轮询队列饿死分析**：单笔状态未变时 `SyncOrderAsync:229-231` 先将 `UpdatedAt` 刷为 `now`，短期内该订单会排到 `OrderBy(o => o.UpdatedAt).Take(20)` 队尾、不会造成 <20 笔时的队头阻塞；但因为弃单**永不退出 `OpenOrders(db)`**，随业务运行弃单数量单调增长（如累积 1,000+ 笔僵尸 `PAYING` 单），每 15 秒仅处理 20 笔（且每笔 PayPal 404/超时均消耗外部 RTT），会导致新产生的真实订单等待数十分钟甚至数小时才能被轮询到，形成**队列级有效饿死**，同时持续消耗渠道 API 配额。
  4. **永久锁死管理操作**：`PaymentBindingService.OpenOrders(db)` 将所有 `PAYING` 单视为在途，导致管理员永久无法解绑/删除对应支付提供商、商品与应用。
  5. **10 分钟释放的额外遗漏（`PollOnceAsync:38-41`）**：释放 `PAYING && ProviderReference == null` 回 `PENDING` 时，(a) 未清空动态选中的 `ProviderId`/`ProviderChannel`（同 `F-M01`）；(b) 对以 `OrderNo` 为 `out_trade_no` 的支付宝/微信未先查单确认渠道是否已建单或已扣款，若进程恰在渠道建单后、写 `ProviderReference` 前崩溃，释放回 `PENDING` 且 `ProviderReference == null` 后将不再被轮询覆盖。
- **建议修复**：
  1. 恢复对 `PAYING` 订单超过 `UnpaidMaxAgeHours` 后的本地收敛：仅当渠道明确响应未支付（`PENDING`、支付宝 `ACQ.TRADE_NOT_EXIST`、PayPal 404 `RESOURCE_NOT_FOUND`；Stripe `status=complete && payment_status=unpaid` 异步支付可保留更长宽限，5xx/网络超时保持豁免）且 `CreatedAt <= cutoff` 时，条件更新为 `EXPIRED`；
  2. 为 `Alipay.CreateAsync` 与 `WeChatPay.CreateAsync` 传入与超期策略对齐的 `time_expire`；
  3. 对 `PAYING && ProviderReference == null` 超时恢复时，支付宝/微信先按 `OrderNo` 查单，未建单且非预选提供商时同步清空 `ProviderId`/`ProviderChannel`。

---

## 四、高危级发现（High）

### [F-H01] 【仍存在】Webhook 重试仍为 5 次固定 10 秒（总窗口 ~40–65 秒），且多副本无锁并发重复投递

- **状态**：**仍存在**
- **位置**：`Services/PaymentWebhook.cs:21, 113-116, 178-184`（`MaxAttempts`、`ProcessDue`、`Fail`）
- **核验结果**：
  - 正面核验：队列持久化在 `payment_notifications`，进程重启后 `ExecuteAsync` 自动恢复投递；应用被删（`app == null`）会置 `Attempts = MaxAttempts` 并记录 `"应用不存在"`，单条异常被捕获并推进重试次数，不会产生无限循环毒消息；HMAC-SHA256 签名与直连 IP 防 DNS Rebinding 正常。
  - 未解决缺陷：
    1. `MaxAttempts = 5` 且 `Fail()` 固定 `NextAttemptAt = DateTime.UtcNow.AddSeconds(10)`，5 次投递在 `0s / 10s / 20s / 30s / 40s`（叠加 5 秒超时约 65 秒）全部耗尽即永久放弃，且管理后台无失败通知查询与重放入口。下游应用一次 1–2 分钟滚动升级即永久丢失 `payment.succeeded`。
    2. `ProcessDue` 仍为无锁 `SELECT ... Take(20)`，多副本部署会并发重复投递同一批通知并互相覆写 `Attempts`/`DeliveredAt`。
- **建议修复**：恢复指数退避（建议 8–10 次，如 `5s, 15s, 30s, 60s, 3m, 10m, 30m, 1h`，与结果页 2 分钟等待超时解耦）；通过 PostgreSQL `FOR UPDATE SKIP LOCKED` 或原子推进 `next_attempt_at` 认领通知；补充管理端失败通知查看与手动重放接口。

---

### [F-H03] 【仍存在】`PaymentBindingService` 无在途即硬删绑定破坏历史退款/争议回调、同应用重绑静默换 `CallbackId`，且下架商品可跨应用锁死删除

- **状态**：**仍存在**
- **位置**：
  - `Services/PaymentBindingService.cs:20-58`（`ChangeAsync`）
  - `Controllers/PaymentController.cs:96, 260-264`（`Delete`、`Notify`）
- **核验结果**：
  - 正面核验：离线编辑与组织管理员权限隔离（`ApplicationController.Save/Delete`、`edit-application.vue`）及 `ApplicationController.Delete` 对活动绑定/商品/在途订单/待发通知/未过期票据的校验完整且运行在 `Serializable` 事务中。
  - 未解决缺陷：
    1. 第 37 行 `if (!row.InFlight) db.PaymentBindings.Remove(row.Binding);` 仅看在途订单，忽略已支付历史订单；解绑后历史订单的退款（`charge.refunded`、`PAYMENT.CAPTURE.REFUNDED`）、拒付争议（`charge.dispute.*`）或迟到成功回调访问 `/api/modules/payment/notify/{channel}/{callbackId}` 全部 404 丢失。
    2. 第 47–54 行：应用 A 在有在途订单时软停用绑定，待在途结束后再次绑定回应用 A，由于 `IsActive || InFlight` 为 `false`，会以全新 `CallbackId` 覆盖旧记录，导致商户后台原 Webhook URL 静默失效。
    3. 第 30–31 行解绑只检查上架商品（`p.Enabled`），放行存在下架商品的提供商解绑并改绑到应用 B；后续应用 B 要删除该提供商时，`PaymentController.Delete:96` 检查全表 `PaymentProducts.AnyAsync(p => p.ProviderIds.Contains(id))`，应用 A 的历史下架商品将跨应用锁死删除。
- **建议修复**：解绑校验口径与 `PaymentController.Delete` 对齐（覆盖全部引用商品，含下架）；对存在历史已支付订单的绑定保留软停用而非硬删；同应用重新启用自己的停用记录时保留原 `CallbackId`；与 `docs/payment-module.md:10` 对齐。

---

### [F-H04] 【仍存在】`PaymentSessions.TicketAsync` 复用旧票据无 TTL 安全余量、隐式依赖调用方已跟踪实体，且 30 分钟边界判断逻辑反向

- **状态**：**仍存在**（新增 1 处小逻辑反向）
- **位置**：`Services/PaymentSessions.cs:41-69`（`TicketAsync`、`FindTicketAsync`）
- **具体问题**：
  1. 第 55 行调用 `FindTicketAsync` 仅要求 `t.ExpiresAt > DateTime.UtcNow`（无安全余量）。剩余 1–2 秒过期的票据仍会被复用返回给结果页，浏览器跳转回应用后应用服务端再查 `/api/payment/app/tickets/query` 极易 404。
  2. 第 45 行以 `.AsNoTracking()` 加行锁查询 `current`，第 61 行却直接写回入参 `order.TicketToken` 并依赖调用方传入已跟踪实体才能落库；一旦调用方传只读实体，`ticket_token` 静默不保存，导致每次轮询无限新写 `payment_tickets`。
  3. 第 50 行本轮新增条件 `if (current.TicketToken != null && current.PaidAt > DateTime.UtcNow.AddMinutes(-30))` 存在反向逻辑：若 `PaidAt` 已超过 30 分钟，该判断跳过复用，却继续落入第 60–68 行**签发一张全新的 10 分钟票据**（目前因 `PaymentStoreController.Result` 在外部先调用了 `IsExpired` 才未被 HTTP 触发，但服务层契约自相矛盾）。
- **建议修复**：复用旧票据要求至少保留安全余量（如 `t.ExpiresAt > DateTime.UtcNow.AddMinutes(2)`）；在 `TicketAsync` 入口显式校验 `current.PaidAt > DateTime.UtcNow.AddMinutes(-30)` 否则抛 `PaymentOrderException`；使用跟踪查询或 `ExecuteUpdateAsync` 显式更新 `payment_orders.ticket_token`。

---

### [F-H05] 【仍存在】测试基线数字真实但支付覆盖严重失衡（后端 6/303，`Modules/Payment` 0 测试），核心回归路径仍全在盲区

- **状态**：**仍存在**
- **位置**：
  - `tests/AuthCenter.Tests/PaymentModuleTests.cs`（2 例：1 `[Fact]` + 1 `[PostgresFact]`）
  - `tests/AuthCenter.Tests/PaymentOrderTests.cs`（1 例 `[PostgresFact]`）
  - `tests/AuthCenter.Tests/PaymentBindingLifecycleTests.cs`（3 例 `[PostgresFact]`）
  - `Modules/Payment/`（0 个测试项目/用例）
  - `web/scripts/interaction.test.mjs`（74 例全量中 22 例涉支付，均为 Playwright Mock JSON）
- **统计真实性核验**：
  - 后端 303 例与前端 74 例（72 顶层 `test()` + 第 2049 行 2 次循环）结构属实，并非虚报；但后端 303 例中仅 **6 例** 与支付相关（不足 2%，且 5 例为需 `AUTHCENTER_TEST_POSTGRES` 才运行的 `[PostgresFact]`）。
  - 仍完全缺失：`Modules/Payment` 四渠道单元测试（签名/验签、PEM、PayPal Capture、Stripe 异步、金额校验）；核心后端 `PaymentAppAuthenticationHandler`、`PaymentAppController`、`PaymentStoreController`、`PaymentOrderPollingService`、`PaymentWebhookDispatcher`（SSRF/HMAC/重试/毒消息）、`PaymentController.Orders/Notify`、`MarkPaidAsync` 并发、DataProtection 持久化与密钥失效恢复、迁移 005/006 脏数据升级测试；以及 Compose 配置解析与容器非 root 写权限冒烟测试（直接导致 `P-B01`/`P-B02` 逃逸）。
- **建议修复**：为 `Modules/Payment` 建立独立 xUnit 测试项目；在 `AuthCenter.Tests` 补齐上述核心支付集成测试与迁移升级测试；CI 纳入 `docker compose config` 与镜像非 root 启动自检。

---

## 五、中危级发现（Medium）

### [P-M01] 【新引入 / 关联 F-H02】结果页与渠道回跳先查单未限制过期宽限窗口，过期令牌可绕过 3 秒节流持续触发上游查单

- **状态**：**新引入**（`F-H02` 修复后引入的边界缺口）
- **位置**：
  - `Controllers/PaymentStoreController.cs:66-67, 113-114, 157-158`（`Checkout`、`Result`、`ProviderReturn`）
  - `Services/PaymentOrderService.cs:229`（`SyncOrderAsync`）
- **具体问题**：
  `F-H02` 修复已将 `SyncOrderAsync` 前移到 `IsExpired(order)` 之前，解决了 30 分钟边界支付成功却返 410 的问题。但三处均未限定最大过期宽限窗口：对于任何早已过期的 `checkoutToken`（只要订单仍处于 `PAYING`，在 `F-B02` 未修前可长期如此），匿名访问 `/api/pay/provider-return/{orderNo}?token=...` 都会先以 `confirm = true` 触发 `SyncOrderAsync`——而 `confirm = true` 会**直接绕过 3 秒防抖冷却**（`confirm || o.UpdatedAt <= due`），持续向 Stripe/PayPal/支付宝/微信发起实时查单（及 PayPal Capture 检查），随后才返回 410。
- **建议修复**：仅当订单处于未过期或过期宽限窗口内（如 `CheckoutTokenExpiresAt > DateTime.UtcNow.AddMinutes(-15)`）时才允许在 `IsExpired` 之前调用 `SyncOrderAsync`；对过期宽限期内的 `ProviderReturn` 同样保留短冷却限制。

---

### [F-M01] 【仍存在】`PayAsync` 失败回滚（及轮询 10 分钟释放）未清除动态选中的 `ProviderId`/`ProviderChannel`

- **状态**：**仍存在**
- **位置**：`Services/PaymentOrderService.cs:181-184, 207-208`、`Services/PaymentOrderPollingService.cs:38-41`
- **具体问题**：模式二（`CENTER`）未预选渠道的订单首次由买家选择渠道 A 发起支付时，`PayAsync` 已将数据库 `ProviderId`/`ProviderChannel` 写入渠道 A；渠道下单失败回滚（或 10 分钟无引用释放）只把 `Status` 恢复为 `PENDING`，未把 `ProviderId`/`ProviderChannel` 置回 `null`，导致买家无法改选渠道 B（报“订单支付方式不可更改”）且刷新后渠道列表消失。
- **建议修复**：在 `PayAsync` 入口记录 `var presetProvider = order.ProviderId != null;`；失败回滚且 `!presetProvider` 时同步置 `ProviderId = null`、`ProviderChannel = null`。

---

### [F-M02] 【仍存在】`?cancelled=1` 前后端契约矛盾：虚报“订单已取消”、误导可重选方式并渲染双按钮

- **状态**：**仍存在**
- **位置**：`web/src/views/pay/checkout.vue:276-290, 349-388`、`web/src/locales/zh-CN/app.ts:177`、`web/src/locales/en-US/app.ts:177`、`web/scripts/interaction.test.mjs:686-695`
- **具体问题**：后端订单仍为 `PAYING` 且已锁定 `ProviderId` 与 `redirectUrl`，但前端 `?cancelled=1` 仍把状态标签强行显示为“订单已取消”、提示“可重新选择支付方式继续支付”并同时渲染“继续前往支付”与“重新支付”两个按钮（点击“重新支付”仅取回同一 `redirectUrl` 且不跳转）；前端测试还把该矛盾行为固化为了正向断言。
- **建议修复**：在单订单单会话设计下，`?cancelled=1` 应保留真实状态“支付中”、提示上次跳转已取消可继续支付或重新下单，仅保留“继续前往支付”主按钮，并同步更新前端测试。

---

### [F-M03] 【仍存在】`PaymentStoreController.Pay` 对 `400`/`409`/`410` 统一误报“支付渠道暂不可用”；`Result`/`ProviderReturn` 未校验 `module.Installed`

- **状态**：**仍存在**
- **位置**：`Controllers/PaymentStoreController.cs:95-97, 111-162`
- **具体问题**：`Pay` 在 `PayAsync` 返回 `400`/`409`/`410` 时仍统一返回 `"支付渠道暂不可用"`；未安装支付模块（`!module.Installed`）但历史库仍有订单时，公开 `Result`/`ProviderReturn` 仍查库返回历史订单状态而非 404。
- **建议修复**：按状态码返回准确文案（`409` → 订单状态已变更或已结束，`410` → 支付会话已过期，`400` → 支付请求参数无效，`503` → 支付渠道暂不可用）；`Result` 与 `ProviderReturn` 入口增加 `if (!module.Installed) return NotFound();`。

---

### [F-M04] 【仍存在】渠道适配器与 Webhook 边缘健壮性缺口

- **状态**：**仍存在**
- **位置**：
  - `Modules/Payment/Alipay.cs:40`（`["subject"] = request.Subject` 未按 256 UTF-8 字节截断，核心允许 200 字符，>85 个中文字符即超限）
  - `Modules/Payment/WeChatPay.cs:48, 88`（`total.GetInt64()` 未判 `ValueKind == JsonValueKind.Number && TryGetInt64`）
  - `Modules/Payment/Program.cs:117, 134, 151`（`request.Create!`、`request.Query!` 未判空，缺字段触发 500 `NullReferenceException`）
  - `Services/PaymentWebhook.cs:42-48, 76-95`（`IsBlocked` 漏封 6to4 `2002::/16`、本地 NAT64 `64:ff9b:1::/48`、基准测试段 `2001:2::/48`；单例 `SocketsHttpHandler` 未设置 `PooledConnectionLifetime`）
- **建议修复**：支付宝 `subject` 使用 `TruncateUtf8Bytes(request.Subject, 256)`；微信安全解析整型金额；`Modules/Payment` 内部端点对 `Create`/`Query` 判空返 400；`IsBlocked` 补封保留 IPv6 网段并配置 `PooledConnectionLifetime = TimeSpan.FromMinutes(2)`。

---

### [F-M05] 【仍存在】迁移 005/006 索引、去重优先级与降级回滚隐患

- **状态**：**仍存在**（核验确认：迁移 `000`–`006` 顺序、旧票据迁移、`provider_redirect_url` 改 `text`、`AuthCenterDbContextModelSnapshot.cs` 与 `DbContext` 完全一致，无模型漂移）
- **位置**：
  - `Migrations/20261219000500_PaymentHardening.cs:18-22, 30-37`
  - `Migrations/20261219000600_PaymentOrderTokens.cs:30`
  - `Services/PaymentOrderPollingService.cs:34`
- **具体问题**：
  1. `PollOnceAsync` 每 15 秒执行 `DELETE FROM payment_tickets WHERE expires_at <= now`，但 `payment_tickets` 仍缺 `expires_at` 索引。
  2. 005 去重重复 `(application_id, app_order_no)` 仍按 `ORDER BY created_at, order_no`，可能保留较早的 `FAILED/EXPIRED` 单而清空较晚 `PAID` 单的 `app_order_no`。
  3. 006 `Down()` 执行 `ALTER COLUMN provider_redirect_url TYPE character varying(2000)`，存量含超长支付宝 URL 时回滚失败。
- **建议修复**：补充 `ix_payment_tickets_expires_at` 索引；005 去重改为 `ORDER BY CASE WHEN status = 'PAID' THEN 0 ELSE 1 END, created_at, order_no`；在升级说明注明 006 回滚限制及升级窗口内在途单重试 422 行为。

---

### [F-M06] 【仍存在（部分解决）】`docs/payment-module.md` 仍存在关键契约矛盾

- **状态**：**仍存在（5 处中已修 3 处，残留 2 处核心矛盾 + 2 处细节不一致）**
- **位置**：`docs/payment-module.md:10, 18, 20, 22`
- **具体背离**：
  1. **已修正**：Webhook 5 次重试（第 18、22 行）、未发起支付 24 小时过期与 10 分钟无引用释放（第 21 行）、仅由 `Payment__AllowLoopback=true` 控制环回（第 22 行）。
  2. **仍与实码相反（第 10 行）**：文档仍称“取消绑定会停用绑定，但保留回调记录以接收迟到通知；重新绑定同一应用会恢复原地址。同一提供商不能改绑到其他应用”——与 `PaymentBindingService.cs` 实际行为完全相反。
  3. **仍与实码相反（第 18 行）**：文档仍称“应用回调地址必须与应用已登记的 redirect URI 同源”——实码 `PaymentOrderService.cs:22` 使用 `RedirectUriPolicy.IsAllowed`，要求**精确匹配**或站点根路径 `/*` 通配符。
  4. **细节滞后与冲突（第 20、22 行）**：第 20 行订单搜索未提及已实现的 `BuyerId`/`TransactionId`；第 22 行称“Compose 已挂载 `authcenter-keys`”，但当前 `docker-compose.payment.yaml` 无法解析且误挂入 `payment`。
- **建议修复**：待代码修完 `P-B01`/`P-B02`/`F-B02`/`F-H01`/`F-H03` 后，按最终落地行为逐条核对重写 `docs/payment-module.md`。

---

## 六、低危级与精简质量发现（Low）

### [F-L01] 【仍存在】无关非支付改动 `user.vue` 未拆离及多处重构残留

- **位置**：
  - `web/src/views/managements/user/user.vue:294`（将群组树右键菜单由 `isPlatformAdmin` 改为 `isAdmin`，与支付模块无关）
  - `Services/PaymentModule.cs:14, 39-45`（`ProvidersAsync` 与 `Provider` record 生产零调用，仅测试调用）
  - `tests/AuthCenter.Tests/PaymentOrderTests.cs:4-12`（6 条未使用的 `using`）
  - `Controllers/PaymentStoreController.cs:84-85, 145` & `web/src/views/pay/types.ts`（匿名 `/checkout` 与 `/result` 仍下发前端未消费的 `returnUrl`、`hasReturnUrl`、`state`、`providerChannel`，且在支付前暴露应用 `returnUrl`/`state`）
  - `Services/PaymentOrderService.cs:19`（`public PaymentSessions Sessions => sessions;` 仅转发 DI）

### [F-L02] 【仍存在】`GlobalExceptionHandler` 全局改为 HTTP 500 脱敏影响面超出支付模块

- **位置**：`Handler/GlobalExceptionHandler.cs:10-11`
- **说明**：方向正确，但修改了全站非支付接口异常响应码与文案行为，合并前需确认存量前端/外部调用方兼容性并在发布说明中标注。

### [F-L03] 【仍存在】`payment-notify` 仍全局 16 并发无来源隔离；`PaymentAppAuthenticationHandler` 401 缺 `WWW-Authenticate` 头

- **位置**：`Program.cs:124`、`Handler/PaymentAppAuthenticationHandler.cs:49-54`

### [F-L04] 【仍存在】`SyncOrderAsync` `confirm == true` 与轮询可并发重叠；前后端零小数币种差 `UYI`/`XPF`；轮询刷新 `UpdatedAt` 污染审计时间

- **位置**：`Services/PaymentOrderService.cs:229-231`、`Modules/Payment/Provider.cs:156-162`、`web/src/utils/currency.ts:2-4`

### [F-L05] 【仍存在】既有产品与纵深安全边界

- **清单**：无退款/争议/关单 API；应用支付 API 与 Webhook 仍复用 OIDC `ClientSecret`；URL 查询参数令牌依赖反代访问日志脱敏；支付宝无沙箱开关；`PaymentController.DeleteProduct` 缺开关 `Version` 校验与事务保护。

---

## 七、正面核验（本轮与既有扎实改动）

1. **`MarkPaidAsync` 资金与通知原子性**：单事务内条件更新状态（`Pending || Paying -> Paid`）、写 `PaymentEvent`、仅首次翻转写 `PaymentNotification`，提交后 `Signal()`；重复/并发/迟到回调不覆写终态、不重复通知。
2. **`F-H02` 修复落位**：`Checkout`、`Result`、`ProviderReturn` 均已改为先 `SyncOrderAsync` 再判过期，修复了 30 分钟边界已完成支付返回 410 的问题。
3. **`PaymentSessions` 密钥异常防护与并发锁**：`CheckoutToken` 与 `TicketAsync` 均已捕获 `CryptographicException` 避免 500；`TicketAsync` 单行 `FOR UPDATE` 无死锁，`FindTicketAsync` 严格校验 `ApplicationId` 与 `Status == Paid`。
4. **前后端订单管理与结果页契约**：`use-payment-orders.ts` 清晰抽离订单表，`BuyerId`/`TransactionId` 贯穿建单、查询、搜索与 Webhook 通知；结果页 `notificationTimedOut` 超时可手动返回且不误导支付状态；收银台/结果页仅 `CENTER` 模式展示返回商品列表。
5. **离线编辑与组织管理员隔离**：`ApplicationController.Save/Delete` 与 `edit-application.vue` 正确保护离线/停用状态下的平台支付绑定，并阻断组织管理员越权读取、修改或删除带支付依赖的应用。

---

## 八、上线前必须完成的阻断清零清单

1. **P0（必须立即修复，否则禁止合入与部署）**：
   - 修复 **P-B01**：删除 `docker-compose.payment.yaml` 第 38–39 行 `payment` 服务下的重复 `volumes`（`authcenter-keys`），确保 `docker compose -f docker-compose.yaml -f docker-compose.payment.yaml --profile payment config` 校验通过且密钥卷严格隔离。
   - 修复 **P-B02**：核心 `Dockerfile` 创建并 `chown app:app` `/app/keys`（`chmod 700`），`docker-compose.yaml` 补齐 `DataProtection__KeyDirectory=/app/keys`；多副本部署切换至 Redis 持久化密钥环或明确单副本/RWX 共享卷要求。
   - 修复 **F-B02**：恢复已受理 `PAYING` 订单超过 `UnpaidMaxAgeHours` 后的安全过期收敛（支付宝 `ACQ.TRADE_NOT_EXIST`、PayPal 404、微信 `time_expire`），并修正 10 分钟无引用释放时的先查单与动态 `ProviderId` 清理。
   - 修复 **F-H01**：恢复 Webhook 指数退避（建议 8–10 次覆盖数小时）并补充多副本数据库抢占锁。
   - 修复 **F-H03**：保护存在历史已支付订单的绑定（软停用不硬删、同应用重绑保留 `CallbackId`），解绑校验包含下架商品。
   - 修复 **F-H04**：`TicketAsync` 复用票据留 TTL 安全余量、修正 30 分钟超时判断方向并显式持久化 `ticket_token`。
2. **P1（实盘接入前必补）**：
   - 修复 **F-H05**：为 `Modules/Payment` 建独立测试工程，补齐核心控制器/鉴权/轮询/Webhook/SSRF/DataProtection/迁移 005–006 集成测试与 Compose 校验。
   - 清理 **P-M01**、**F-M01**–**F-M06**（宽限窗口、`PayAsync` 回滚清 `ProviderId`、`?cancelled=1` 契约对齐、`Pay` 状态码文案、渠道/SSRF 边缘健壮性、`payment_tickets.expires_at` 索引与 005 去重优先级、校对 `docs/payment-module.md`）并拆离无关改动 `user.vue`。
