<div align="center">
  <img alt="HuiPass Logo" width="92" src="./web/public/AuthCenterLogo.svg">
  <h1>HuiPass</h1>
  <p>
    A self-hosted, multi-protocol Identity and Access Management (IAM) platform built with .NET 10, PostgreSQL, and Redis.
  </p>
  <p>
    <a href="#architecture">Architecture</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="./docs/system-guide.md">User Guide (中文)</a> ·
    <a href="#integrating-an-application">Integrating an Application</a> ·
    <a href="#configuration-and-local-development">Local Development</a> ·
    <a href="#screenshots">Screenshots</a> ·
    <a href="./README.md">简体中文</a>
  </p>
</div>

HuiPass manages user identities, single sign-on (SSO), and client applications in one place. It supports **OAuth 2.0**, **OpenID Connect (OIDC)**, **SAML 2.0**, and **CAS**, and can also act as a federation broker to external identity providers.

Guides (Chinese): [Using HuiPass by role](./docs/system-guide.md) · [SSH public key API](./docs/ssh-public-keys.md) · [Login page configuration](./web/docs/login-config.md).

## Architecture

![HuiPass system architecture diagram](./docs/architecture.svg)

A single ASP.NET Core 10 service hosts the Vue 3 login pages, admin console, and authentication endpoints. PostgreSQL stores users, groups, applications, certificates, and provider configurations. Redis holds sessions, authorization codes, verification codes, and temporary tickets. Avatars and uploads use local disk or S3-compatible storage.

<details>
<summary><strong>Key Capabilities and Optional Integrations</strong></summary>

- **Multi-Protocol SSO**
  - **OAuth 2.0 / OIDC**: Authorization code flow (with PKCE) and implicit/hybrid response types, plus Discovery, JWKS, Token Introspection, and UserInfo endpoints.
  - **SAML 2.0**: SP-initiated SSO (HTTP-Redirect and HTTP-POST bindings), IdP metadata XML, signed responses, optional assertion encryption, and custom attribute mapping.
  - **CAS**: CAS 1.0 / 2.0 / 3.0 ticket validation, proxy tickets, and SAML validation.
- **Authentication & Account Security**
  - Password login (BCrypt), email/SMS verification code login, and passwordless FIDO2 / WebAuthn passkeys.
  - Users can import multiple SSH public keys. Authorized applications can read keys for a specified user, or list a group's keys when its administrator enables bulk sharing. See the [SSH public key API](./docs/ssh-public-keys.md).
  - Login methods are configured per application. Users can enable multi-factor authentication (MFA) via TOTP, email, or SMS and use one-time recovery codes.
  - Built-in rate limiting on login and verification endpoints, session invalidation via security stamp on password/MFA/permission changes, session listing, and token revocation.
- **Application, Group & User Administration**
  - Register multiple client applications with independent redirect URIs, scopes, signing certificates (RSA / ECDSA), token lifetimes, and customizable login page branding.
  - Only administrators assigned directly to `built-in` manage the platform. Administrators assigned directly to another top-level group manage users in its subtree, physical subgroups inside that organization, and applications exclusive to that organization. They have read-only access to login audits for those users. Shared clients remain platform-managed.
  - Business roles are inherited from all ancestor groups. Administrators can reset passwords and create or update accounts with the [Excel import template](./web/public/user-import-template.xlsx) within their scope.
- **Pluggable Providers** (configured in the admin console)
  - **External IdPs**: OAuth 2.0, OIDC, SAML 2.0, and WeChat.
  - **CAPTCHA**: Built-in image CAPTCHA, hCaptcha, reCAPTCHA v2, Cloudflare Turnstile, Aliyun Captcha, and Tencent TSec.
  - **Email & SMS**: SMTP (MailKit), Twilio, and Tencent Cloud SMS.
  - **File Storage**: Local filesystem or S3-compatible object storage.
  - **Payment Center**: Supports Alipay desktop and in-person QR payments, WeChat Pay Native and H5, Stripe and PayPal. Optional isolated `payment-v4` process with encrypted provider instances, application-defined and catalog products, temporary checkout tokens, app webhooks/polling, tickets, and admin order tracking. See the [payment module guide](./docs/payment-module.md).

</details>

## Quick Start

### 1. Start the Services (Docker Compose)

```bash
git clone https://github.com/dacongda/auth-center-beta.git
cd auth-center-beta
```

> [!IMPORTANT]
> The default configuration publishes port `8080` on all network interfaces. For a local trial, change `0.0.0.0:8080:8080` to `127.0.0.1:8080:8080` in [`docker-compose.yaml`](./docker-compose.yaml) before starting the services.

```bash
docker compose up -d --build
docker compose ps
```

`--build` builds the application from the local checkout. Docker and GitHub Actions use the same [Dockerfile](./Dockerfile) to build [web/](./web/) and copy `web/dist/` into `/app/wwwroot/`. No submodule checkout is required. To use a published image instead, run `docker compose pull hui-pass` followed by `docker compose up -d --no-build`.

| Service | Image | Purpose | Port |
| --- | --- | --- | --- |
| `hui-pass` | `dacongda/auth-center-beta:master` | HuiPass server (Web UI + API) | `8080` (mapped to `0.0.0.0:8080:8080`) |
| `postgres-auth` | `postgres:17` | PostgreSQL database (persisted in `./data/postgres`) | Not exposed by default |
| `redis-auth` | `redis/redis-stack:latest` | Redis session and ticket store | Not exposed by default |

On startup, HuiPass automatically runs EF Core migrations and seeds an empty database with the default `built-in` group, `default` application, signing certificate, built-in image CAPTCHA provider, and initial administrator account.

Self-registration is disabled when `built-in` is first created. Upgrades preserve existing registration settings. Review each top-level group's registration switch in the group editor.

### 2. First Sign-In

Open [http://localhost:8080](http://localhost:8080) and sign in with the seeded administrator credentials:

- **Username**: `admin`
- **Password**: `rootroot`

### 3. Security & Production Notes

- **Change default credentials immediately**: Update the `admin` password right after first sign-in. For non-local deployments, set matching passwords in `POSTGRES_PASSWORD` and `ConnectionStrings__UserContext` before PostgreSQL initializes the database.
- **Serve over HTTPS**: Production deployments should terminate TLS / HTTPS in front of HuiPass; WebAuthn passkeys and secure SSO flows depend on HTTPS.
- **Set a canonical public URL**: Configure `ServerStrings__FrontEndUrl` (for example `https://auth.example.com`) so the OIDC `issuer`, SAML metadata, and callback URLs remain consistent.
- **Configure trusted reverse proxies**: Behind a non-loopback reverse proxy, set `ReverseProxy__KnownProxies__0` (and additional indices as needed) so `X-Forwarded-For` / `X-Forwarded-Proto` and IP-based login rate limiting work as expected.
- **Persist uploads and review container privileges**: `docker-compose.yaml` does not mount `/app/upload` by default—mount a persistent volume or configure S3-compatible storage if you store avatars/uploads. Review container settings before production use (for instance, `redis-auth` currently enables `privileged: true`).

---

## Integrating an Application

### 1. Register the Application

Sign in to the admin console and create or edit an application with:

- **Client ID** (also used for SAML/CAS routing) and **Client Secret** (server-side only, for token exchange, introspection, and authorized SSH public key reads)
- **Allowed redirect URIs** (OAuth `redirect_uri`, SAML ACS, CAS `service`): exact matches by default. Use `https://example.com/*` only if every path on that origin is trusted. It does not include other schemes, ports or subdomains. Registering the exact callback already allows its origin to fetch Discovery and JWKS via CORS. UserInfo additionally checks the bearer token’s own client. See the [Grafana example](./docs/system-guide.md#41-单点登录协议oidc--saml--cas).
- **Authorized groups**, **scopes**, and **signing certificate**. Optionally set a **sign-in role filter** per group. Any matching personal, inherited or system role qualifies. The closest group rule overrides its ancestors; without a rule, the group remains unrestricted.
- **Login methods and external IdPs** (optional)

### 2. OAuth 2.0 / OIDC

| Endpoint | Method & Path | Notes |
| --- | --- | --- |
| Discovery | `GET /.well-known/openid-configuration` | OIDC discovery document |
| JWKS | `GET /.well-known/jwks` | Public signing keys (RS / ES) |
| Authorization | `GET /auth/login` | Browser login entry accepting OAuth/OIDC query parameters |
| Token | `POST /api/oauth/token` | HTTP Basic auth; form-encoded `grant_type=authorization_code`, `code`, `redirect_uri`, and `code_verifier` when using PKCE |
| UserInfo | `GET /api/user/userinfo` | Bearer access token with `openid`; `profile` and `email` enable the name and email claims, respectively |
| Introspection | `POST /api/oauth/introspect` (alias `/api/oauth/introspection`) | HTTP Basic auth; returns token active state and claims |

> The `refresh_token` grant type and RP-initiated logout are not currently implemented.

At the discovered `/auth/login` endpoint, `client_id` determines which authorized top-level groups have a default application. A single eligible organization is selected automatically; otherwise the user chooses from the available organizations. `/auth/login/{groupName}` preselects an authorized organization and rejects an unauthorized one. There is no need to grant access to `built-in`.

Opening `/` or `/auth/login` directly without `client_id` or a group name enters the top-level organization selected by the platform administrator in **System administration → Default login organization**. The administrator can also choose **Let users choose (no default organization)**: the page then lists every top-level organization with a usable default application, and selecting one navigates to that organization's login page `/auth/login/{groupName}` (auto-selected when only one is available). The organization chooser is no longer shown on an organization-specific login page. When the setting is unset or becomes unavailable (deleted, moved, or its default application is no longer usable), sign-in falls back to `built-in`. Explicit `/auth/login/{groupName}` links and `client_id` single sign-on are unaffected. When the default is not `built-in`, platform administrators can still sign in to the built-in organization at `/auth/login/built-in`.

Example authorization request:

```text
https://auth.example.com/auth/login?response_type=code&client_id=YOUR_CLIENT_ID&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&scope=openid%20profile%20email&state=RANDOM_STATE
```

### 3. SAML 2.0

| Endpoint | Method & Path | Notes |
| --- | --- | --- |
| IdP Metadata | `GET /api/saml/metadata/{clientId}` | SAML 2.0 XML metadata |
| SSO (HTTP-Redirect) | `GET /auth/login-saml/{clientId}` | Redirect binding entry |
| SSO (HTTP-POST) | `POST /api/saml/login-saml/{clientId}` | POST binding entry |

### 4. CAS

| Endpoint | Method & Path | Notes |
| --- | --- | --- |
| Login entry | `GET /auth/login-cas/{clientId}?service=YOUR_SERVICE_URL` | CAS login page |
| CAS 1.0 validate | `GET /cas/{groupName}/{clientId}/validate` | Ticket validation |
| CAS 2.0 validate | `GET /cas/{groupName}/{clientId}/serviceValidate` | Service ticket validation |
| CAS 2.0 proxy | `GET /cas/{groupName}/{clientId}/proxyValidate`, `GET /cas/{groupName}/{clientId}/proxy` | Proxy ticket validation and issuance |
| CAS 3.0 validate | `GET /cas/{groupName}/{clientId}/p3/serviceValidate`, `GET /cas/{groupName}/{clientId}/p3/proxyValidate` | CAS 3.0 validation endpoints |
| CAS SAML validate | `POST /cas/{groupName}/{clientId}/samlValidate` | SAML 1.1 ticket validation |

> In the `Development` environment, Swagger UI is exposed at `/swagger` for inspecting the management API endpoints (`/api/*`).

---

## Configuration and Local Development

### Core Configuration

Configure HuiPass via `appsettings.json`, `appsettings.Development.json` (gitignored), or environment variables (using `__` for nested keys):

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

- `ConnectionStrings:UserContext` (required): PostgreSQL connection string.
- `ConnectionStrings:RedisContext` (required): Redis connection string (honors `defaultDatabase`; defaults to DB 0).
- `ServerStrings:ServerName`: Prefix for the session cookie name and WebAuthn Relying Party display name.
- `ServerStrings:DefaultDN`: Default certificate subject DN when creating new certificates.
- `ServerStrings:FrontEndUrl`: Public base URL; falls back to the incoming request `Scheme://Host` when empty. Set it to `http://localhost:5889` when running the frontend dev server separately.
- `ReverseProxy:KnownProxies`: Trusted reverse proxy IP addresses.
- `baseDir`: Root directory for local file uploads (default `./upload`, served at `/api/static`).

### Running and Building from Source

**Prerequisites:**

- .NET 10 SDK
- PostgreSQL (Compose uses PostgreSQL 17)
- Redis
- Node.js 22.x (22.18 or later) or 24.x, and pnpm 10 (only for frontend development or builds)

```bash
# 1. Clone the repository, which includes the frontend
git clone https://github.com/dacongda/auth-center-beta.git
cd auth-center-beta
```

```bash
# 2. Run the backend (configure PostgreSQL and Redis connection strings first)
# The default http launch profile listens on http://localhost:5195 with Swagger at /swagger.
dotnet run --project AuthCenter.csproj --launch-profile http
```

```bash
# 3. Run the frontend dev server in another terminal from the repository root
# Listens on port 5889 and proxies /api, /cas, and /.well-known to http://localhost:5195
cd web
pnpm install --frozen-lockfile
pnpm dev
```

Run either option below from the repository root. `wwwroot/` is not tracked in Git, and the container build ignores any locally generated static assets.

```bash
# Option A: Build frontend static assets for the backend to serve
bash build.sh
dotnet run --project AuthCenter.csproj --launch-profile http
```

```bash
# Option B: Build the combined frontend + backend Docker image
docker build -t huipass .
```

### Tech Stack

| Layer | Technology |
| --- | --- |
| Backend Runtime | .NET 10 (ASP.NET Core) |
| Database & ORM | PostgreSQL + Entity Framework Core 10 (Npgsql) |
| Cache & Sessions | Redis (StackExchange.Redis) |
| Frontend | Vue 3 + Naive UI + Vite + pnpm (standalone `web/` project) |
| Auth & Security | BCrypt.Net-Next, Microsoft.IdentityModel.Tokens / JWT, Fido2, Otp.NET |
| Other Libraries | MailKit, NPOI, SkiaSharp, AWSSDK.S3 |

## Screenshots

| Login Page | Workspace | Account Settings |
| :---: | :---: | :---: |
| [![Login Page](./web/docs/screenshots/login-page.png)](./web/docs/screenshots/login-page.png) | [![Workspace](./web/docs/screenshots/workspace.png)](./web/docs/screenshots/workspace.png) | [![Account Settings](./web/docs/screenshots/account-center-basic-info.png)](./web/docs/screenshots/account-center-basic-info.png) |

## Status

HuiPass is currently **v0.1** and remains experimental. The payment center is an experimental feature and should be used only in test environments, not for live production payments. APIs, configuration options, and database schemas may change between releases. Back up your database before upgrading and evaluate risk before using it in production.

## Related Links

- [Frontend development and testing](./web/README.md)
- Docker Hub: [dacongda/auth-center-beta](https://hub.docker.com/r/dacongda/auth-center-beta)

## License

Licensed under the [Apache License 2.0](./LICENSE).
