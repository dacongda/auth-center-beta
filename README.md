<div align="center">
  <img alt="HuiPass Logo" width="92" src="./web/public/AuthCenterLogo.svg">
  <h1>HuiPass</h1>
  <p>
    自托管、多协议身份认证与访问管理平台，基于 .NET 10、PostgreSQL 与 Redis 构建。
  </p>
  <p>
    <a href="#系统架构">系统架构</a> ·
    <a href="#快速开始">快速开始</a> ·
    <a href="./docs/system-guide.md">系统使用指南</a> ·
    <a href="#接入应用">接入应用</a> ·
    <a href="#配置与本地开发">本地开发</a> ·
    <a href="#界面预览">界面预览</a> ·
    <a href="./README_en.md">English</a>
  </p>
</div>

HuiPass 集中管理用户身份、单点登录（SSO）和客户端应用接入。它支持 **OAuth 2.0**、**OpenID Connect（OIDC）**、**SAML 2.0** 和 **CAS**，并可作为联邦代理接入外部身份源。

常用操作：[组织登录与账户设置](./docs/system-guide.md#21-登录方式) · [重设密码与批量导入](./docs/system-guide.md#33-用户管理与-excel-批量导入) · [SSH 公钥接口](./docs/ssh-public-keys.md) · [登录页配置](./web/docs/login-config.md)。

## 系统架构

![HuiPass 系统架构图](./docs/architecture.svg)

同一个 ASP.NET Core 10 服务托管 Vue 3 登录页、管理后台和认证端点。PostgreSQL 保存用户、群组、应用、证书与提供者配置；Redis 保存会话、授权码、验证码与临时票据。头像与上传文件可存放在本地磁盘或 S3 兼容存储。

<details>
<summary><strong>主要能力与可选集成</strong></summary>

- **多协议单点登录**
  - **OAuth 2.0 / OIDC**：支持授权码模式（含 PKCE）与隐式/混合响应类型，提供 Discovery、JWKS、Token Introspection 与 UserInfo 端点。
  - **SAML 2.0**：支持 SP 发起的 SSO（HTTP-Redirect / HTTP-POST 绑定）、IdP 元数据导出、响应签名、可选断言加密与自定义属性映射。
  - **CAS**：支持 CAS 1.0 / 2.0 / 3.0 票据校验、代理票据（Proxy）与 SAML 校验。
- **身份验证与安全**
  - 支持密码（BCrypt）、邮箱/短信验证码，以及 FIDO2 / WebAuthn 通行密钥（Passkey）登录。
  - 账户中心支持导入和删除多把 SSH 公钥；应用可按普通群组或虚拟群组读取成员公钥，两类群组分别控制批量读取。详见 [SSH 公钥接口](./docs/ssh-public-keys.md)。
  - 可按应用配置登录方式。用户可启用 TOTP、邮箱或短信多因素认证（MFA），并使用一次性恢复代码。
  - 内置登录与验证接口限流、密码/MFA/权限变更后的会话失效机制（SecurityStamp），以及会话查看与令牌撤销。
- **应用、群组与用户管理**
  - 支持多客户端应用注册，可分别配置回调地址、作用域、签名证书（RSA / ECDSA）、令牌有效期与登录页样式。
  - 支持层级群组和角色继承。直属 `built-in` 的管理员拥有全局管理权限，其他顶级群组的直属管理员可管理本组织及下级人员、本组织内的实体子群组和专属应用，并只读审计本组织人员的登录会话。详见[组织管理范围](./docs/system-guide.md#3-系统管理员组织应用与安全配置)。
  - 管理员可重设用户密码，在「管理 → 用户列表」下载 [Excel 导入模板](./web/public/user-import-template.xlsx)，批量新增或更新用户。
- **可插拔外部集成**（在管理后台按需配置）
  - **[支付中心（独立容器）](./docs/payment-module.md)**：默认关闭，支持支付宝电脑网站支付与当面付扫码、微信 Native 扫码与 H5 支付、Stripe 和 PayPal。支持支付提供商实例、应用定义商品和中心定义商品两种支付模式、临时支付令牌、票据查询、应用 webhook 与轮询。
  - **外部身份源**：OAuth 2.0、OIDC、SAML 2.0、微信。
  - **验证码**：内置图形验证码、hCaptcha、reCAPTCHA v2、Cloudflare Turnstile、阿里云验证码、腾讯云验证码。
  - **邮件与短信**：SMTP（MailKit）、Twilio、腾讯云短信。
  - **文件存储**：本地目录或 S3 兼容对象存储。

</details>

## 快速开始

### 1. 启动服务（Docker Compose）

```bash
git clone https://github.com/dacongda/auth-center-beta.git
cd auth-center-beta
```

> [!IMPORTANT]
> 默认配置将 `8080` 端口开放到所有网络接口。仅在本机试用时，请在启动前将 [`docker-compose.yaml`](./docker-compose.yaml) 中的 `0.0.0.0:8080:8080` 改为 `127.0.0.1:8080:8080`。

```bash
docker compose up -d --build
docker compose ps
```

`--build` 从本地源码构建主服务。Docker 和 GitHub Actions 使用同一份 [Dockerfile](./Dockerfile)，从 [web/](./web/) 构建前端，将 `web/dist/` 复制到镜像的 `/app/wwwroot/`，无需初始化旧版子模块。如需直接使用已发布镜像，运行 `docker compose pull hui-pass` 和 `docker compose up -d --no-build`。

| 服务名 | 镜像 | 用途 | 端口 |
| --- | --- | --- | --- |
| `hui-pass` | `dacongda/auth-center-beta:master` | HuiPass 主服务（前端界面 + API） | `8080`（默认映射 `0.0.0.0:8080:8080`） |
| `postgres-auth` | `postgres:17` | PostgreSQL 数据库（持久化至 `./data/postgres`） | 默认不对外暴露 |
| `redis-auth` | `redis/redis-stack:latest` | Redis 会话与临时票据存储 | 默认不对外暴露 |

服务启动后会自动执行 EF Core 数据库迁移，并在空库时初始化默认群组（`built-in`）、默认应用（`default`）、默认签名证书、内置图形验证码及初始管理员账号。

首次创建 `built-in` 时默认禁止自助注册。升级不改变已配置的注册策略。管理员可在「管理 → 群组列表 → 编辑」核对每个顶级群组的「禁止注册」开关。

### 2. 首次登录

在浏览器访问 [http://localhost:8080](http://localhost:8080)，使用初始管理员账号登录：

- **用户名**：`admin`
- **密码**：`rootroot`

### 3. 安全与生产部署提示

- **立即修改默认凭据**：首次登录后立即修改管理员密码。非本地部署应在首次初始化数据库前同步修改 `POSTGRES_PASSWORD` 和 `ConnectionStrings__UserContext` 中的密码。
- **启用 HTTPS**：生产环境应通过反向代理或 TLS 终止提供 HTTPS；WebAuthn / 通行密钥与安全 SSO 接入均依赖 HTTPS。
- **固定公开访问地址**：通过环境变量 `ServerStrings__FrontEndUrl` 设置对外访问的完整基础地址（如 `https://auth.example.com`），确保 OIDC `issuer`、SAML 元数据及回调地址一致。
- **配置可信反向代理**：若位于非本机反向代理之后，需配置 `ReverseProxy__KnownProxies__0`（及更多索引）以信任代理 IP，确保 `X-Forwarded-For` / `X-Forwarded-Proto` 与按来源 IP 限流生效。
- **持久化上传目录与容器权限**：`docker-compose.yaml` 默认未挂载 `/app/upload`；如使用本地存储保存头像或文件，请挂载持久卷或改用 S3 兼容存储。同时，上线前请按实际环境检查并收紧容器配置（例如 `redis-auth` 默认配置了 `privileged: true`）。

---

## 接入应用

### 1. 在管理后台创建应用

使用管理员账号登录控制台后，新建或编辑应用并确认以下配置：

- **Client ID**（也是 SAML / CAS 路由标识）和 **Client Secret**（仅在应用服务端使用，用于令牌交换、校验及授权范围内的 SSH 公钥读取）
- **允许的回调地址**（OAuth `redirect_uri`、SAML ACS 与 CAS `service`）：默认精确匹配。整站可信时可登记 `https://example.com/*`，仅放行同协议、主机和端口下的路径。发现文档和公钥集按登记地址的来源开放跨域读取，无需通配符。详见 [Grafana 接入及跨域规则](./docs/system-guide.md#41-单点登录协议oidc--saml--cas)。
- **允许登录的群组**、**作用域（Scopes）**与**签名证书**。还可按群组设置[登录角色筛选](./docs/system-guide.md#31-群组角色与应用授权)，用户的有效角色命中任一项即可。
- **登录方式及外部身份源**（可选）

### 2. OAuth 2.0 / OIDC

| 端点 | 方法与路径 | 说明 |
| --- | --- | --- |
| Discovery | `GET /.well-known/openid-configuration` | 自动发现配置 |
| JWKS | `GET /.well-known/jwks` | 公钥集合（RS / ES） |
| 授权入口 | `GET /auth/login` | 浏览器跳转登录页，携带 OAuth/OIDC 查询参数 |
| Token | `POST /api/oauth/token` | HTTP Basic 认证，表单传 `grant_type=authorization_code`、`code`、`redirect_uri`；使用 PKCE 时还需传 `code_verifier` |
| UserInfo | `GET /api/user/userinfo` | Bearer 访问令牌必须包含 `openid` 作用域，`profile` 和 `email` 分别用于获取姓名和邮箱信息 |
| Introspection | `POST /api/oauth/introspect`（别名 `/api/oauth/introspection`） | HTTP Basic 认证，检查 Access Token 状态 |

> 当前版本未实现 `refresh_token` 授权类型及 RP 发起的登出（RP-initiated logout）。

通过 Discovery 的 `/auth/login` 发起授权时，系统根据 `client_id` 匹配已获许可且配置了默认应用的顶级组织。只有一个时自动选中，多个时由用户选择。也可以使用 `/auth/login/{groupName}` 预选组织，未授权的组织会被拒绝。无需为此给应用额外授权 `built-in`。

未携带 `client_id` 与组织名直接访问 `/` 或 `/auth/login` 时，进入平台管理员在「系统管理 → 默认登录组织」设置的顶级组织；也可设置为「由用户选择（无默认组织）」，此时页面列出所有配置了可用默认应用的顶级组织，点击后跳转到对应组织的登录页 `/auth/login/{groupName}`（只有一个可选时自动选中）。进入具体组织后不再显示组织选择器。未配置或该组织失效（删除、移动、默认应用不再可用）时自动回退 `built-in`。显式 `/auth/login/{groupName}` 与带 `client_id` 的单点登录不受该设置影响。默认登录组织不是 `built-in` 时，平台管理员仍可通过 `/auth/login/built-in` 登录内置组织。

示例授权请求：

```text
https://auth.example.com/auth/login?response_type=code&client_id=YOUR_CLIENT_ID&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid%20profile%20email&state=RANDOM_STATE
```

### 3. SAML 2.0

| 端点 | 方法与路径 | 说明 |
| --- | --- | --- |
| IdP 元数据 | `GET /api/saml/metadata/{clientId}` | 返回 SAML 2.0 XML 元数据 |
| SSO（HTTP-Redirect） | `GET /auth/login-saml/{clientId}` | Redirect 绑定入口 |
| SSO（HTTP-POST） | `POST /api/saml/login-saml/{clientId}` | POST 绑定入口 |

### 4. CAS

| 端点 | 方法与路径 | 说明 |
| --- | --- | --- |
| 登录入口 | `GET /auth/login-cas/{clientId}?service=YOUR_SERVICE_URL` | CAS 登录页入口 |
| CAS 1.0 校验 | `GET /cas/{groupName}/{clientId}/validate` | 票据校验 |
| CAS 2.0 校验 | `GET /cas/{groupName}/{clientId}/serviceValidate` | 服务票据校验 |
| CAS 2.0 代理 | `GET /cas/{groupName}/{clientId}/proxyValidate`、`GET /cas/{groupName}/{clientId}/proxy` | 代理票据校验与签发 |
| CAS 3.0 校验 | `GET /cas/{groupName}/{clientId}/p3/serviceValidate`、`GET /cas/{groupName}/{clientId}/p3/proxyValidate` | CAS 3.0 校验端点 |
| CAS SAML 校验 | `POST /cas/{groupName}/{clientId}/samlValidate` | SAML 1.1 票据校验 |

> 在 `Development` 环境下，可通过 `/swagger` 查看完整的管理端 API 文档。

---

## 配置与本地开发

### 核心配置项

可通过 `appsettings.json`、`appsettings.Development.json`（已被 `.gitignore` 忽略）或环境变量（嵌套键使用 `__` 分隔）配置：

```json
{
  "ConnectionStrings": {
    "UserContext": "Host=localhost;Username=postgres;Password=CHANGE_ME;Database=hui_pass",
    "RedisContext": "localhost:6379"
  },
  "ServerStrings": {
    "ServerName": "HuiPass",
    "DefaultDN": "CN=HuiPass",
    "FrontEndUrl": ""
  },
  "ReverseProxy": {
    "KnownProxies": []
  },
  "baseDir": "./upload"
}
```

- `ConnectionStrings:UserContext`（必填）：PostgreSQL 连接字符串。
- `ConnectionStrings:RedisContext`（必填）：Redis 连接字符串（支持指定 `defaultDatabase`，未指定时默认使用 DB 0）。
- `ServerStrings:ServerName`：Session Cookie 名称前缀与 WebAuthn Relying Party 名称。
- `ServerStrings:DefaultDN`：新建证书时的默认主题名称（DN）。
- `ServerStrings:FrontEndUrl`：公开基础 URL；留空时回退为当前请求的 `Scheme://Host`。前后端分开开发时设为 `http://localhost:5889`。
- `ReverseProxy:KnownProxies`：可信反向代理 IP 列表。
- `baseDir`：本地上传文件根目录（默认 `./upload`，静态映射路径为 `/api/static`）。

### 本地源码运行与构建

**环境要求**：

- .NET 10 SDK
- PostgreSQL（Compose 使用 17）
- Redis
- Node.js 22.18+（22.x）或 24.x 与 pnpm 10（仅构建或开发前端时需要）

```bash
# 1. 克隆仓库（已包含前端）
git clone https://github.com/dacongda/auth-center-beta.git
cd auth-center-beta
```

```bash
# 2. 启动后端（请先配置 PostgreSQL 与 Redis 连接字符串）
# 默认 http 配置监听 http://localhost:5195，Development 模式下提供 /swagger
dotnet run --project AuthCenter.csproj --launch-profile http
```

```bash
# 3. 启动前端开发服务（另一个终端，从仓库根目录执行）
# 默认监听 5889 端口，并将 /api、/cas、/.well-known 代理至 http://localhost:5195
cd web
pnpm install --frozen-lockfile
pnpm dev
```

从仓库根目录执行以下任一方式。`wwwroot/` 不纳入 Git，容器构建也不会读取本地静态产物。

```bash
# 方式 A：构建前端静态文件并由后端托管
bash build.sh
dotnet run --project AuthCenter.csproj --launch-profile http
```

```bash
# 方式 B：使用 Dockerfile 一体化构建前后端镜像
docker build -t huipass .
```

### 技术栈

| 层级 | 技术 |
| --- | --- |
| 后端运行时 | .NET 10 (ASP.NET Core) |
| 数据库与 ORM | PostgreSQL + Entity Framework Core 10 (Npgsql) |
| 缓存与会话 | Redis (StackExchange.Redis) |
| 前端 | Vue 3 + Naive UI + Vite + pnpm（独立工程 `web/`） |
| 认证与安全库 | BCrypt.Net-Next、Microsoft.IdentityModel.Tokens / JWT、Fido2、Otp.NET |
| 其他组件 | MailKit、NPOI、SkiaSharp、AWSSDK.S3 |

## 界面预览

| 登录页 | 工作台 | 账户设置 |
| :---: | :---: | :---: |
| [![登录页](./web/docs/screenshots/login-page.png)](./web/docs/screenshots/login-page.png) | [![工作台](./web/docs/screenshots/workspace.png)](./web/docs/screenshots/workspace.png) | [![账户设置](./web/docs/screenshots/account-center-basic-info.png)](./web/docs/screenshots/account-center-basic-info.png) |

## 项目状态

HuiPass 当前版本为 **v0.1**，仍处于测试阶段。支付中心列为测试功能，仅建议在测试环境使用，请勿接入生产实盘收款。API 接口、配置项与数据库结构可能在版本间调整；升级前请先备份数据库，并在投入生产前自行评估风险。

## 相关链接

- [前端开发与测试说明](./web/README.md)
- Docker Hub：[dacongda/auth-center-beta](https://hub.docker.com/r/dacongda/auth-center-beta)

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 开源。
