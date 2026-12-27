# 支付中心：可选独立进程

> **测试功能 v0.1**：支付中心仅建议用于测试和评估环境，请勿直接接入生产实盘收款。独立服务内部接口契约仍为 `payment-v4`。

主平台管理 PayPal、支付宝、Stripe、微信支付多个实例，以及应用定义商品和中心定义商品两种支付模式。独立进程按 `payment-v4` 契约保护配置、校验回调并调用渠道下单/查单。

两种支付模式（应用定义商品、支付中心定义商品）及其票据、轮询和主动通知已实现，早期设计参考见[支付模式规划](./payment-modes-plan.md)。

## 应用绑定与通知

1. 在「支付中心 → 支付提供商 → 新增支付提供商」填写唯一名称、渠道与[商户配置](../Modules/Payment/README.md)。同一渠道可以新增多个实例。设置密文随实例保存在 `provider` 表，Compose 的 `payment-keys` 卷须独立备份，不能删除。通过 `PAYMENT_PUBLIC_URL`（非 Compose 使用 `Modules__Payment__PublicUrl`）设置核心公开 HTTPS 地址，未设置则使用 `ServerStrings:FrontEndUrl`。
2. 到「应用列表 → 编辑应用 → 提供商与表单 → 提供商列表」按名称选择并提交。一个应用可绑定多个同渠道提供商，每个实例独立绑定一个应用。取消绑定会停用绑定，但保留回调记录以接收迟到通知；重新绑定同一应用会恢复原地址。同一提供商不能改绑到其他应用。
3. 在「支付中心 → 支付提供商」复制绑定后生成的 `/api/modules/payment/notify/{channel}/{callbackId}` 地址，在渠道后台或下单请求中设置通知地址。没有公网基址时需补全 HTTPS 域名。反向代理须保留请求体和签名头。
4. 「回调记录」显示最新 100 条验签通过的事件。按渠道、商户、通知 ID 去重，成功落库或已接收才应答成功。支付宝返回纯文本 `success`，其他渠道返回 HTTP 204。

## 支付宝和微信支付

在「支付中心 → 支付提供商」选择渠道及支付方式。支付宝默认电脑网站支付，可改为当面付扫码支付。微信支付默认 Native 扫码支付，可改为 H5 支付。两种渠道均只支持人民币。需要同时开放扫码和网页支付时，分别新增实例并用展示名称标明用途，再绑定应用和商品。

微信 H5 适用于手机外部浏览器，需登记收银台域名并正确传递用户 IP。具体参数、官方文档和代理设置见[支付服务说明](../Modules/Payment/README.md#支付宝与微信支付的下单方式)。保存配置只校验字段和密钥格式，不能证明商户已开通相应产品。

## 两种支付模式

- **应用定义商品**：应用后端使用现有 `ClientId` / `ClientSecret`（HTTP Basic），调用 `POST /api/payment/app/orders` 提交应用订单号、金额（最小货币单位）、币种、商品名、`providerId`、可选 `returnUrl`/`notifyUrl`，获得 `checkoutUrl`。用户支付后，应用通过 `GET /api/payment/app/orders/{orderNo}` 或 `POST .../sync` 轮询；配置了 `notifyUrl` 时中心会推送 HMAC 签名的 `payment.succeeded` webhook（签名头 `X-Pay-Signature: t=...,v1=...`，使用应用 `ClientSecret` 对 `t.payload` 做 HMAC-SHA256）。
- **支付中心定义商品**：平台管理员在支付中心「商品」页签维护商品、归属应用、金额、可用支付提供商、默认返回方式与地址。应用后端可调用 `POST /api/payment/app/checkout-sessions` 获取 `checkoutUrl`；用户也可直接访问 `/pay/products` 商品页。
- 支付完成返回模式：`APP_TICKET` 会携带 `payment_ticket` 跳回应用回调页，应用后端用 `POST /api/payment/app/tickets/query`（应用 Basic 凭证 + 票据）查询订单状态；票据可并存、10 分钟过期，不会被后续结果页轮询作废。`CENTER_RESULT` 等待应用 webhook 2xx（失败最多重试 5 次，结果页最多等待 2 分钟；超时会显示未确认并允许手动返回）后跳回应用页面。应用回调地址必须与应用已登记的 redirect URI 同源。
- 应用支付接口统一位于 `/api/payment/app/*`，使用独立的应用鉴权方案（HTTP Basic `ClientId:ClientSecret`，恒定时间比对，失败返回 401），不读取管理端 Cookie；公开商品/收银台接口位于 `/api/pay/*`，不依赖 Session，不接受应用密钥和管理端 Cookie。支付成功只由支付中心对渠道回调/查单结果确认，浏览器回跳和票据不能直接改变订单。支付功能关闭后，公开商品、建单、收银台和支付接口立即返回 404；已发起的在途订单仍可通过只读结果页和渠道回跳完成状态收敛。
- 支付中心新增「订单」页签和 `GET /api/modules/payment/orders` 管理接口，可按订单号/应用订单号/商品搜索，按状态筛选并分页查看所有用户订单。
- 支付功能启用且独立服务在线时，后台任务按 `Payment:PollIntervalSeconds`（默认 15 秒）轮询未支付订单（状态 `PENDING/PAYING`），向渠道查单并收敛状态；渠道返回 503/超时不视为过期；未发起渠道支付的订单在 `Payment:UnpaidMaxAgeHours`（默认 24 小时）后标记为 `EXPIRED`，支付发起中断留下的无渠道引用会在 10 分钟后释放回 `PENDING`；PayPal 已批准未回跳的订单会自动 Capture。功能关闭或模块未安装时不执行渠道查单。
- 核心默认拒绝内网、环回、链路本地和云元数据地址的 Webhook 投递，并防 DNS Rebinding；本地联调可显式设置 `Payment__AllowLoopback=true`。核心 Data Protection 密钥默认可通过 `DataProtection__KeyDirectory` 持久化，Compose 已挂载 `authcenter-keys`；多副本部署必须使用所有副本可读写的共享卷或统一外部密钥存储。核心调用独立支付服务可通过 `Modules__Payment__InternalToken` / `Payment__InternalToken` 配置共享内部令牌。`payment_notifications` 最多重试 5 次并按指数退避，保留最后错误；退款/争议/关单尚未实现，相关渠道通知只记录事件、不触发履约。

## Docker Compose

在仓库根目录使用同一套配置管理容器。普通 `docker compose up -d --build` 不安装支付服务。需要支付目录时：

```bash
# 1. 为核心配置内部地址；此时还不启动支付进程
docker compose -f docker-compose.yaml -f docker-compose.payment.yaml up -d --build hui-pass

# 2. 在系统管理启用开关后，启动独立服务
docker compose -f docker-compose.yaml -f docker-compose.payment.yaml --profile payment up -d --build payment
```

1. 直属顶级 `built-in` 的管理员更换初始密码，在「我的账户」启用 TOTP 后重新登录。
2. 在「系统管理」开启支付中心，填写变更原因和当前六位 TOTP。已启用但服务未运行时，支付菜单仍不可见。执行第 2 条命令后刷新系统管理页，看到就绪状态即可进入「支付中心」。
3. 关闭开关后停止管理访问，已有绑定仍接收迟到通知。确认通知处理结束或完成移交，再停止进程。停用不清空审计历史。

```bash
docker compose -f docker-compose.yaml -f docker-compose.payment.yaml --profile payment stop payment
```

**开关控制访问，不直接启停容器。** 核心没有 Docker 管理权限。只关闭开关不会释放仍在运行的独立进程。需要完全移除时，先关开关、停容器，再用相同配置执行 `rm -f payment`，并用默认配置重新部署核心。不要对整个项目执行带卷删除的操作。

## 不使用 Docker

在本机单独启动模块，端口可改：

```bash
dotnet run --project Modules/Payment/Payment.csproj --no-launch-profile -- --urls http://127.0.0.1:5280
```

核心沿用原来的 PostgreSQL、Redis 配置，并在启动前设置 `Modules__Payment__Endpoint=http://127.0.0.1:5280`。地址只允许根路径；非本机、非 Compose 服务 `payment` 的地址须使用 HTTPS。仅配置可信的内部服务，不对公网开放模块端口。关闭时先关开关，再停止独立进程。

## 状态与权限

- 「已安装」仅表示核心已配置有效的服务地址。打开或刷新「系统管理」会按需检查 `/health`，即使开关关闭也可看到服务是否在线；禁用时不在后台轮询。开关开启且服务在线才开放入口。安全设置区分别显示密码和 TOTP 进度，可直接跳转至未完成项。
- `GET /api/system/features` 查看状态；`PUT /api/system/features/payment` 提交目标 `enabled`、当前 `version`、1–200 字变更原因 `reason` 与 `totp`。开关与审计合并为一条 `feature_changes` 记录，最新版本生效，没有记录即关闭。同版本并发更新或复用已成功的 TOTP 时间步返回 409，刷新并等待新验证码后再操作。
- `GET /api/modules/payment/providers`、`GET /api/modules/payment/events` 仅向平台管理员提供结构化数据，由主平台原生组件渲染。独立服务收不到管理令牌或 Cookie。
