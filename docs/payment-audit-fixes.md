# 支付中心审计问题修复记录

对应审计报告：[payment-audit.md](./payment-audit.md)。

## 已修复

| 编号 | 修复内容 |
| --- | --- |
| B-01 | `FromSettings` 允许 `PublicKey` / `PrivateKey` 使用 PEM 所需的空白和换行（含字面量 `\n`），拒绝 NUL 等控制字符；支付宝、微信支付标准 PEM 私钥可保存。 |
| B-02 | 新订单号改为 `po_` + 24 位十六进制（27 字符，满足微信 32 字节限制）；微信请求补充 `Accept` 与 `User-Agent`；支付宝签名时间显式使用 UTC+8。 |
| B-03 | `/api/pay/*` 商品、详情、建单、收银台、支付接口在支付功能关闭或模块未安装时返回 404；只保留在途结果页和渠道回跳进行状态收敛。 |
| B-04 | 前端应用/提供商 `displayName` 等字段允许缺失和 `null`；数据解析、网络和 500 错误进入页内错误态并可重试，不再踢到 `/403`。 |
| B-05 | 移除 `PublicBase()` 对请求 `Host` 的回退；Webhook 投递使用 DNS 解析后 socket 连接并过滤环回、私网、链路本地、唯一本地和元数据地址，禁止自动重定向和代理；本地联调需显式配置 `Payment__AllowLoopback=true` 或环回公开基址。 |
| H-01 | 新增应用订单号唯一索引；`PayAsync` 原子认领订单并拒绝终态复活；查单失败状态使用条件更新避免覆盖 `PAID`；通知使用 `ON CONFLICT (order_no) DO NOTHING`，并发回调不再返回 500。 |
| H-02 | 回调/查单金额和币种必须非空且一致；终态订单收到迟到支付只记录事件、不翻转状态；微信响应验签 fail-closed 且 `REFUND` 不再视为 `PAID`；支付宝查单响应增加 RSA2 验签。 |
| H-03 | 票据改为独立 `payment_tickets` 表，可并存且 10 分钟过期，不再覆盖旧票据；结果页校验 token/支付时间窗口；重试创建非 `PENDING` 订单不再作废旧 checkout token。 |
| H-04 | 后台轮询覆盖所有未结束的 `PENDING/PAYING` 订单；渠道返回 503/超时不会按 24 小时过期；PayPal 已批准订单在轮询中自动 Capture；无渠道订单也会按最大时长过期。 |
| H-05 | `/api/payment/app/*` 与 `/api/pay/*` 跳过 Session 初始化；公开接口增加 120 次/分钟/IP 限流；查单增加进程内 3 秒节流；PayPal OAuth token 缓存；前端结果页在终态、已支付、404/410/主要错误和超时上限时停止轮询；公开 `/pay` 请求不携带管理端 Authorization。 |
| H-06 | 应用支付接口改用独立鉴权 scheme，HTTP Basic 恒定时间比对并返回 401；取消应用绑定时软停用 `PaymentBinding`（保留迟到回调地址），同一提供商不能改绑其他应用；删除应用有绑定时拒绝；返回地址必须与应用已登记的 redirect URI 同源；支付页面增加 `no-store` 与 `no-referrer` 响应头。 |
| M-01 | 订单查询、公开收银台/结果响应、Webhook 载荷补充 `productPublicId`、`transactionId`、`state`、`mode`、`returnUrl`、`hasReturnUrl` 等字段。 |
| M-02 | Stripe 密钥前缀与运行模式一致、补充异步支付成功事件和订单元数据；PayPal `PAYER_ACTION_REQUIRED` 保持待支付；金额最小单位严格解析，拒绝非法小数精度、千分位和负号；支付宝拒绝非 CNY；PayPal token 缓存。 |
| M-03 | 核心调用支付服务超时放宽到 30 秒；支付路径模型校验返 400；未处理异常返 500 且不泄露原始异常文本；订单字段增加空值与长度校验。 |
| M-04 | 收银台已有 redirectUrl 需显式点击继续支付，`cancelled=1` 可重新支付；APP 模式无 returnUrl 隐藏返回商品入口；管理页签切换同步路由且不新增历史；支付服务离线时可编辑未变更绑定的应用其它字段。 |
| M-05 | 删除已绑定或仍有未结束订单的提供商/商品被拒绝；订单表补充 `(status, updated_at)` 与 `created_at` 索引。 |
| M-06 | Webhook 最大重试从 5 次提升到 10 次并指数退避，失败记录最后错误和告警日志；文档明确退款、争议、关单边界。 |
| L-01 | 更新中英文 README、支付模块 README、部署说明；Compose 支付服务增加重启策略、TZ（Asia/Shanghai）和日志轮转；模块镜像增加基于 `/health` 的容器健康检查。 |
| L-02 | 增加可选内部服务共享令牌；公开支付/结果页跳转前校验 http/https；二维码按需加载并拆出 vendor；旧环境变量提供商与加密配置的 `configured` 口径统一为实际可下单配置。 |

## 仍需注意的边界

- 退款、争议、关单尚未实现，相关渠道通知只记录事件，不触发新的履约。
- 多副本部署尚未增加分布式轮询/Webhook 锁；当前依赖订单条件更新、通知唯一约束和应用按 eventId 去重。生产多副本前应补充数据库 advisory lock 或队列。
- 商品写操作尚未加入版本号乐观锁。
- 支付宝沙箱模式未新增；目前只使用生产网关。
- 应用回调地址校验复用了应用已登记的 redirect URI 同源白名单，未新增独立支付回调地址配置项。
- 浏览器回跳仍携带 checkout token 或票据在 URL 中，已限制缓存、Referrer 和访问窗口；后续可改为服务端 PRG 会话。
- 当前自动化测试已覆盖核心订单流程、渠道密钥/协议校验和前端交互，但支付控制器与后台轮询/Webhook 服务仍缺少独立集成测试。
