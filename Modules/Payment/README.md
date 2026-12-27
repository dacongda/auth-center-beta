# 支付服务（payment-v4）

> 支付中心测试功能 v0.1。仅建议用于测试环境，请勿接入生产实盘收款。`payment-v4` 是核心与独立服务之间的内部接口契约，不是产品版本号。

独立 .NET 10 进程，只供核心通过受信内网访问。服务负责按实例解封配置、验签通知、创建/查询/确认渠道支付。服务不保存订单，也不判断是否应履约。核心负责订单、去重、持久化和向渠道应答。不要对公网开放该端口。

```sh
dotnet run --project Modules/Payment/Payment.csproj --no-launch-profile -- --urls http://127.0.0.1:5280
```

## 配置

### 配置键按进程区分

支付服务（本目录）只读取下表的键；把核心的键配置到支付容器（或反之）不会生效：

| 配置键（环境变量写法） | 所属进程 | 用途 |
| --- | --- | --- |
| `Payment__KeyDirectory`（兼容 `Modules__Payment__KeyDirectory`） | 支付服务 | Data Protection 密钥环目录 |
| `Payment__InternalToken`（兼容 `Modules__Payment__InternalToken`） | 支付服务 | 共享内部令牌；设置后除 `GET /health` 外所有路径都必须携带一致的 `X-Payment-Internal-Token` |
| `PayPal__*`、`Alipay__*`、`Stripe__*`、`WeChatPay__*` | 支付服务 | 仅迁移前实例和 `GET /providers` 使用的旧环境配置 |
| `ASPNETCORE_URLS` 或 `--urls` | 支付服务 | 监听地址 |
| `Modules__Payment__Endpoint`、`Modules__Payment__PublicUrl`、`Modules__Payment__InternalToken` | 核心 | 支付服务地址、公开 HTTPS 地址、调用支付服务时附带的内部令牌 |
| `Payment__AllowLoopback`、`Payment__PollIntervalSeconds`、`Payment__UnpaidMaxAgeHours` | 核心 | Webhook 环回开关、轮询间隔、未支付订单最长保留时间 |

核心同时存在 `Modules:Payment:*` 与 `Payment:*` 两种前缀（如 `Modules__Payment__PublicUrl` 与 `Payment__AllowLoopback`），支付服务同时存在 `Payment__*` 与旧渠道键，这是现状而非通用约定；部署时请按上表分别设置，不要把 `Payment__AllowLoopback` 等核心键写进支付容器。

核心生成公开地址（回跳、取消、通知）时使用 `Modules:Payment:PublicUrl`，为空才回退到 `ServerStrings:FrontEndUrl`，**不会**根据当前请求的 `Scheme://Host` 推导。两者都为空或不是合法公开地址时，建单与发起支付会直接报错，不会退化为相对路径。请显式配置 HTTPS 公开地址（Compose 中为 `PAYMENT_PUBLIC_URL`）。

在管理界面为每个支付提供商实例分别填写下表字段。同一渠道可以有多个实例，每个实例只绑定一个商户。配置保存时核心将明文转交支付服务，支付服务按渠道和实例 GUID 使用 ASP.NET Core Data Protection 密封，核心只持久化密文和公开商户标识。更换密钥时需重新提交完整配置。不得记录请求体或向客户端返回密文。

设置 `Payment__KeyDirectory` 指向支付服务独占、可写且持久化的目录；不设置时使用 Data Protection 默认位置。容器重建和滚动部署要保留密钥环，同一环境的支付副本共享密钥环，核心不得挂载。限制目录权限并加密备份，丢失密钥后旧配置无法解封。生产和测试环境使用不同的密钥环、商户凭据和端点。

各字段均为非空字符串，商户标识限 1–128 位 ASCII 字母、数字、`_`、`-` 或 `.`。`PublicKey` 与 `PrivateKey` 允许正常空白与换行（PEM 中的空格/换行，也可使用字面量 `\n` 表示换行），但拒绝 NUL 等控制字符（仅 `\r`、`\n`、`\t` 可作为控制字符）。`PublicKey` 支持 PEM 或 Base64 编码的 SubjectPublicKeyInfo；`PrivateKey` 支持 PEM（`BEGIN PRIVATE KEY`、`BEGIN RSA PRIVATE KEY`，含多行 PEM 与 `\n` 转义）或 Base64 编码的 PKCS#8，RSA 密钥至少 2048 位。

| 渠道 | 必填字段 | 接收范围与校验 |
| --- | --- | --- |
| PayPal | `MerchantId`、`WebhookId`、`ClientId`、`ClientSecret`、`Environment`（`Sandbox` 或 `Live`） | `PAYMENT.CAPTURE.*`，要求 `resource.payee.merchant_id` 匹配；按[官方回传协议](https://developer.paypal.com/api/rest/webhooks/rest.md)向对应环境的固定 HTTPS 接口提交原始事件。不下载通知中的证书，不跟随重定向。模拟器事件不适用于此接口。OAuth `access_token` 按 `expires_in` 缓存并提前刷新。查单以原始订单状态和 capture 状态为准：`CREATED`、`PAYER_ACTION_REQUIRED`、`APPROVED` 均为 `PENDING`，`VOIDED` 为 `FAILED`；只有 `purchase_units[0].payments.captures[0].status == "COMPLETED"` 且 capture 金额/币种与订单一致时才返回 `PAID`（`COMPLETED` 订单若 capture 为 `PENDING`/缺失或为 `DECLINED`/`FAILED`，分别保持 `PENDING`/`FAILED`）。`confirm` 只在原始订单状态为 `APPROVED` 时 `POST /capture`；`CREATED`、`PAYER_ACTION_REQUIRED`、`VOIDED` 不会触发 capture。capture 返回 5xx 或 429 时映射为 503，业务 4xx 按订单实际状态映射并把渠道错误写入服务日志。以 `PayPal-Request-Id: capture-{orderNo}` 幂等。`description` 超过 127 字符时在适配器内截断；未设置 `brand_name`，由 PayPal 商户后台决定品牌展示。 |
| Alipay | `SellerId`、`AppId`、`PublicKey`（支付宝公钥）、`PrivateKey`（应用私钥） | 仅支持 `CNY`，下单非 `CNY` 返回 `400`；请求时间戳固定使用 UTC+8。交易异步通知与 `alipay.trade.page.pay` / `alipay.trade.precreate` / `alipay.trade.query`；通知对解码、排序后的参数做 RSA2 验签，查单对 `alipay_trade_query_response` 节点的原始 JSON 文案做 RSA2 验签（缺失或错误 `sign` 拒绝），核对 `seller_id` 与 `app_id`。 |
| Stripe | `AccountId`、`WebhookSecret`（`whsec_` 开头）、`LiveMode`（`true` 或 `false`）、`SecretKey` | `SecretKey` 前缀必须与 `LiveMode` 一致：`sk_test_` / `rk_test_` 对应 `false`，`sk_live_` / `rk_live_` 对应 `true`。Checkout Session 创建/查单与 `payment_intent.*`、`charge.*`、`checkout.session.*` 回调；验签窗口 ±300 秒，核对 `livemode`。直连事件通常不含 `account`，必须使用该账户独占的端点签名密钥；有 `account` 时必须匹配。`checkout.session.async_payment_succeeded` 视为已支付；`checkout.session.completed` 要求 `payment_status=paid`；`payment_intent.succeeded` 要求 `status=succeeded`；`charge.succeeded` 要求 `captured=true` 且 `paid=true`（仅授权未 capture 不算已支付）。金额字段（`amount_total`/`amount_received`/`amount`）为 `null` 或非数字时按缺失处理，不返回 400。查单：`payment_status` 为 `paid` 或 `no_payment_required` 时返回 `PAID`，`status=expired` 返回 `EXPIRED`，`status=complete && payment_status=unpaid`（SEPA、Boleto 等异步支付）保持 `PENDING`，由后续 Webhook 收敛。创建时写入 `payment_intent_data[metadata][orderNo]` 以便后续事件关联订单。 |
| WeChatPay | `MerchantId`、`AppId`、`PublicKeyId`、`PublicKey`（微信支付公钥）、`ApiV3Key`（32 字节）、`MerchantSerialNo`、`PrivateKey` | API v3 Native 或 H5 下单/查单和直连商户交易通知；请求携带 `Accept: application/json` 与固定 `User-Agent`，`description` 超过 127 个 UTF-8 字节时在适配器内按字符截断。响应与通知验签均为 fail-closed：必须存在签名、时间戳、Nonce、Serial，且响应 `Wechatpay-Serial` 等于 `PublicKeyId`，缺失或不匹配即拒绝；±300 秒时间窗，AES-256-GCM 认证解密后核对 `mchid`、`appid`。查单 `trade_state=REFUND` 不视为 `PAID`（映射为 `FAILED`），`SUCCESS` 仍为 `PAID`。 |

## 支付宝与微信支付的下单方式

在提供商配置字典中可选填 `Mode`，值区分大小写。旧密文和旧环境配置未指定时沿用原有方式。管理界面按实例设置，重配凭据时需重新选择方式。先更新支付进程和核心，再使用新界面保存配置。两个渠道均只收人民币，核心和支付进程都使用整数分，支付宝适配器负责转为两位小数的元。

| 渠道 | Mode | 收银台行为 |
| --- | --- | --- |
| Alipay | `Page`（默认） | 电脑网站支付，用户点击继续前往支付宝 |
| Alipay | `Precreate` | [当面付预下单](https://github.com/alipay/alipay-easysdk/blob/master/APIDoc.md)，使用 `alipay.trade.precreate` 和 `FACE_TO_FACE_PAYMENT`，核对签名和商户订单号后展示 `qr_code` |
| WeChatPay | `Native`（默认） | [Native 下单](https://pay.wechatpay.cn/doc/v3/merchant/4012791877)，展示 `code_url` 对应的二维码 |
| WeChatPay | `H5` | [H5 下单](https://pay.wechatpay.cn/doc/v3/merchant/4012791834)，在手机外部浏览器中点击继续支付，使用 `Wap` 场景和 `h5_url` |

- 支付宝需开通所选产品。预下单与查单均使用 RSA2 校验原始响应节点。买家尚未发起交易时，查单返回的 `ACQ.TRADE_NOT_EXIST` 保持待支付。
- 微信需使用直连商户、与商户号绑定的应用和[微信支付公钥](https://pay.wechatpay.cn/doc/v3/merchant/4013053249)。支付服务对[支付成功通知](https://pay.wechatpay.cn/doc/v3/merchant/4012791902)验签并解密。查单核对应用、商户及订单号，HTTP 错误不改变订单状态。
- H5 需开通权限并在商户平台登记收银台域名。按[微信调起指引](https://pay.wechatpay.cn/doc/v3/merchant/4012791831)配置 HTTPS 公网入口。反向代理应覆盖用户传入的转发头，在核心的 `ReverseProxy:KnownProxies` 中登记可信代理地址。核心从连接获取用户 IP，支付服务不会从浏览器请求体读取 IP。
- 微信 H5 链接有效期为 5 分钟，不写入数据库。收银台点击即将过期的链接时，会重新加载订单并获取新链接，用户再次点击即可支付。重用同一商户订单号，收银台会话过期后无法续用。回跳只触发查单，支付结果仍以验签通知或查单为准。

## 内部接口

- `GET /health` 不需要内部令牌（唯一豁免路径），返回纯文本 `payment-v4`，响应头 `X-Module-Contract` 同值。配置 `Payment__InternalToken` 后其余所有路径均校验 `X-Payment-Internal-Token`。容器 `HEALTHCHECK` 因此无需在命令行携带令牌。
- `POST /configure/{channel}/{instance:guid}` 接收上表字段组成的 JSON 字典，不含渠道前缀。校验成功只返回 `{merchant, protectedSettings}`，不代表渠道联通。
- `POST /verify/{channel}/{instance:guid}` 接收 JSON `{protectedSettings, body, contentType, headers}`。`body` 为通知原始字节的 Base64 字符串，解码后最多 256 KiB；`headers` 为渠道验签头字符串字典。原始 `contentType` 仅接受 UTF-8，支付宝为 `application/x-www-form-urlencoded`，其余为 `application/json`。密文不得跨渠道或实例使用。
- `POST /create/{channel}/{instance:guid}` 接收 `{protectedSettings, create:{orderNo,amountMinor,currency,subject,returnUrl,notifyUrl,cancelUrl,payerClientIp}}`，返回 `{reference,redirectUrl,qrCode}`。`payerClientIp` 仅微信 H5 必填，支持 IPv4 和 IPv6。`cancelUrl` 可选，Stripe 与 PayPal 的 `cancel_url` 使用 `cancelUrl ?? returnUrl`，其余渠道忽略。`description`/商品名称由渠道适配器按各自限制截断，核心契约字段长度不变。`POST /query/...` 与 `POST /confirm/...` 接收 `{protectedSettings, query:{reference,orderNo}}`，返回规范化 `{status,reference,transactionId,amountMinor,currency}`。`status` 为 `PAID`、`PENDING`、`FAILED` 或 `EXPIRED`；金额按币种小数位严格校验，非法精度、千分位、负号或超范围时 `amountMinor` 为 `null`。超时或渠道异常返回 503，核心保留订单待确认并向渠道查单收敛；`PAID` 仅在渠道确认资金已完成时返回，capture 金额/币种与订单不一致时拒绝返回 `PAID`（映射为 503 供核心保留 `Unavailable`）。
- 校验通过返回 `200` 与 JSON `{eventId, eventType, transactionId, merchant, reference, amountMinor, currency, paid}`：`reference` 为渠道侧关联的订单号/引用（如 Stripe `client_reference_id` 或 metadata `orderNo`、支付宝/微信 `out_trade_no`、PayPal `custom_id`/`order_id`，可能为 `null`）；`amountMinor` 为最小货币单位金额（无法按币种严格解析时为 `null`）；`currency` 为币种（支付宝固定 `CNY`，可能为 `null`）；`paid=true` 仅表示渠道确认已收款，退款、争议、撤销等事件不会为 `true`。字段或验签不合规（含微信响应缺少签名/时间戳/Nonce/Serial 或 Serial 不匹配、支付宝查单响应缺失 `sign` 或验签失败）返回 `400`，未知渠道 `404`，过大 `413`，媒体类型不符 `415`，未配置或渠道验证服务不可用 `503`。重复通知仍须由核心去重。
- `GET /providers` 仅读取旧环境配置（如 `Stripe__AccountId`），返回四项 `{channel, configured, merchant}`，不列出新实例。仅未迁移实例可以显式传 `protectedSettings: ""` 使用旧配置；解封失败不会回退。

## 能力边界

本服务只实现支付创建、查单、确认（PayPal capture）和通知验签，**不支持退款、争议、关单接口**。退款、争议与关单必须在渠道商户后台人工处理，核心侧仅保留已通过验签事件的事件记录、告警与订单状态，不提供发起退款的 API：

- 退款/争议/撤销/过期类通知不会返回 `paid=true`，也不会触发履约；能否落库取决于渠道验签事件白名单。
- Stripe：`charge.refunded`、`charge.dispute.*`、`charge.failed`、`checkout.session.expired` 等在签名与 `livemode` 校验通过后返回 `paid=false`，由核心记录并告警；查单 `status=expired` 映射为 `EXPIRED`，已支付订单不会因退款通知被改回 `PAID`。
- PayPal：只接受 `PAYMENT.CAPTURE.*`；`PAYMENT.CAPTURE.COMPLETED` 为 `paid=true`，`REFUNDED`/`REVERSED`/`DENIED` 等为 `paid=false`。`CUSTOMER.DISPUTE.*` 不在白名单内，返回 `400` 且不落事件，需在 PayPal 商户后台处理。
- 支付宝：仅 `TRADE_SUCCESS`/`TRADE_FINISHED` 为 `paid=true`，`TRADE_CLOSED` 等为 `paid=false`；查单 `TRADE_CLOSED` 映射为 `FAILED`。
- 微信支付：仅 `TRANSACTION.SUCCESS` 且交易 `trade_state=SUCCESS` 为 `paid=true`，退款/撤销通知为 `paid=false`；查单 `REFUND` 映射为 `FAILED`、`CLOSED`/`REVOKED`/`PAYERROR` 为 `FAILED`。
- 争议/拒付期间资金可能被渠道冻结或追回，核心的 `payment_events` 与告警仅用于人工对账，不会自动关闭订单、退款或冲正。
