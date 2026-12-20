# 支付中心第二轮审计问题修复记录

对应报告：[payment-audit-round2.md](./payment-audit-round2.md)。

## 已修复

| 编号 | 修复内容 |
| --- | --- |
| R2-B01 | 支付镜像 `HEALTHCHECK` 改为合法 `CMD` 形式且不携带内部令牌；`/health` 豁免内部令牌，其余路径继续校验；模块配置键兼容 `Modules:Payment:*` 与 `Payment:*`。 |
| R2-B02 | PayPal 查单/确认先读取原始订单，仅 `APPROVED` 才发起 Capture；5xx/429 映射为 503 不再吞错；只有 capture 状态为 `COMPLETED` 且金额/币种一致才返回 `PAID`；Stripe/PayPal cancel_url 使用独立 `cancelUrl`。 |
| R2-H01 | `MarkPaidAsync` 使用条件更新，仅允许从非终态转为 `PAID`，并发下不会覆盖 `EXPIRED`/`FAILED`；写入事件后通过唯一约束和 `ON CONFLICT` 去重。 |
| R2-H02 | 渠道创建请求不因浏览器断连取消；请求异常或失败时使用独立取消令牌回滚 `PAYING` 状态，避免订单永久卡死。 |
| R2-H03 | 已停用绑定的提供商在无未结束订单、未被商品引用时允许删除；应用选项查询包含停用绑定，避免其他应用误选后保存才报错。 |
| R2-H04 | Stripe `complete + unpaid` 映射为 `PENDING`，异步支付成功保持可收敛。 |
| R2-H05 | Webhook 仅通过显式 `Payment:AllowLoopback` 放行环回；单条通知异常不影响整批，取消不计重试次数；`HttpClient` 复用并补全部分 IPv6 保留段过滤。 |
| R2-H06 | `UseRateLimiter()` 前移到认证之前，携带无效应用凭据的请求不再绕过限流；异常处理中间件前移。 |
| R2-H07 | 支付功能关闭时结果页、渠道回跳不触发查单/Capture；结果页仅在功能启用时签发票据，避免签发必 404 的查票。 |
| R2-M01 | 结果页先查单再判断过期窗口，避免边界丢支付结果；票据保留最多 10 个活跃记录并清理过期项；收银台也检查已支付订单的时间窗口。 |
| R2-M02 | 后端传递独立取消地址；前端终态订单隐藏支付按钮，`cancelled=1` 可重付；Mode=APP 无论 returnUrl 是否为空均隐藏 `返回商品列表`入口。 |
| R2-M03 | 显式 `confirm=true`（渠道回跳/主动同步）不再被 3 秒节流误拦；同一订单增加单飞锁，避免并发重复查单/确认。 |
| R2-M04 | 签发 checkout token 前要求公开基址合法；前端商品/详情页对缺失或非法 checkoutUrl、后端错误显示明确提示，不再点击无响应。 |
| R2-M05 | 迁移 005 在创建唯一索引前把历史重复 `(application_id, app_order_no)` 的后到记录置空，并回填 `product_public_id`。 |
| R2-M06 | 后台轮询逐单隔离异常并记录日志，单笔失败不再阻断整批。 |
| R2-M07 | 金额/币种不符、退款/争议事件增加告警日志；`UseExceptionHandler` 移到前置中间件区域。 |
| R2-M08 | `IsAllowedReturnUrl` 复用 `RedirectUriPolicy`（拒绝控制字符、反斜杠、fragment 并支持白名单语义），`AppendQuery` 保留 URL fragment 位置。 |
| R2-L01 | Stripe 金额字段缺失不再抛 400；`charge.succeeded` 要求 `captured/paid` 为真，`payment_intent.succeeded` 校验状态。 |
| R2-L02 | 支付服务离线编辑应用时显示可读支付提供商名称或占位提示；收银台在显示名为空时仍显示支付方式行。 |
| R2-L03 | `/pay/*` 页面请求跳过 Session 中间件；未匹配 `/api/*` 返回 404，不再被 SPA 兜底成 HTML 200。 |
| R2-L04 | 管理员订单搜索改为大小写不敏感；商品金额增加上限；应用订单 Description 可空；微信/PayPal 渠道描述按渠道限制截断。 |
| R2-L05 | Webhook 每批复用 HttpClient；补充 IPv6 文档/基准/NAT64/Teredo 等保留段过滤。 |
| R2-L06 | 支付模块 README 重新整理配置键、回退语义和退款边界；移除 PayPal 硬编码品牌名。 |

## 仍需注意的边界

- `Modules/Payment` 仍没有正式提交到仓库的独立测试项目（本轮通过反射临时测试验证了 PayPal/Stripe 状态与 PEM 解析，但未落入 CI）。
- 支付控制器、后台轮询任务、Webhook 投递任务仍缺少专用集成测试。
- 多副本部署尚无 PostgreSQL advisory lock / `FOR UPDATE SKIP LOCKED` 保护轮询和 Webhook 投递；当前依赖条件更新、通知唯一约束与应用按 eventId 去重。
- 商品写入尚未加入版本号乐观锁。
- 支付宝沙箱模式未新增；仅使用生产网关。
- 退款、争议、关单尚未实现，只记录事件和告警日志，需人工处理。
- 旧的票据列仍保留在 `payment_orders` 中（代码已改用独立 `payment_tickets` 表），未在迁移中删除，避免破坏已有升级路径。
- 应用支付返回地址仍复用应用 redirect URI 白名单；未登记回调地址的既有应用需要先补充配置。
- `payment-notify` 仍使用全局并发限制，尚未按来源 IP 隔离。
- 核心配置键仍存在 `payment:` 与 `Modules:Payment:*` 两种前缀；文档已说明各自归属，后续可统一。
