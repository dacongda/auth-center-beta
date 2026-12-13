using AuthCenter.Data;
using AuthCenter.Handler;
using AuthCenter.Models;
using AuthCenter.Providers.IdProvider;
using AuthCenter.Utils;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.IdentityModel.Tokens;
using StackExchange.Redis;
using System.IdentityModel.Tokens.Jwt;
using System.Text.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace AuthCenter.Controllers
{
    [Controller]
    [Route("api/[controller]")]
    public class OAuthController(IDistributedCache cache, AuthCenterDbContext authCenterDbContext, IConfiguration configuration, IDatabase database) : Controller
    {
        private readonly IDistributedCache _cache = cache;
        private readonly AuthCenterDbContext _authCenterDbContext = authCenterDbContext;
        private readonly IConfiguration _configuration = configuration;

        private string RequestUrl => ControllerUtils.GetFrontUrl(_configuration, Request);

        [HttpPost("token", Name = "Oauth token api")]
        [Authorize(AuthenticationSchemes = BasicAuthorizationHandler.BasicSchemeName, Roles = "app")]
        public async Task<IActionResult> Token([FromForm] string? code,
            [FromForm(Name = "grant_type")] string? grantType,
            [FromForm(Name = "redirect_uri")] string? redirectUri,
            [FromForm(Name = "code_verifier")] string? codeVerifier,
            [FromForm] string? scope, [FromForm(Name = "client_id")] string? clientId)
        {
            Response.Headers.CacheControl = "no-store";
            Response.Headers.Pragma = "no-cache";
            if (!Request.HasFormContentType || string.IsNullOrEmpty(code) || string.IsNullOrEmpty(grantType))
                return OAuthError("invalid_request", "form code and grant_type are required");
            if (grantType != "authorization_code")
                return OAuthError("unsupported_grant_type", "only authorization_code is supported");

            var app = HttpContext.Items["application"] as Application;
            if (app?.ClientId is null || (clientId is not null && clientId != app.ClientId))
                return OAuthError("invalid_client", "application not found or client_id mismatch");
            if (app.Cert is null || app.AccessExpiredSecond <= 0 || app.ExpiredSecond <= 0)
                return OAuthError("invalid_grant", "application token configuration is invalid");

            var cacheKey = $"Login:OAuth:Code:{code}";
            var serializedGrant = await _cache.GetStringAsync(cacheKey);
            if (string.IsNullOrEmpty(serializedGrant))
                return OAuthError("invalid_grant", "code invalid or expired");

            OAuthAuthorizationCode? grant;
            try
            {
                grant = JsonSerializer.Deserialize<OAuthAuthorizationCode>(serializedGrant);
            }
            catch (JsonException)
            {
                return OAuthError("invalid_grant", "code invalid or expired");
            }
            if (grant is null || !OAuthCodeRules.ValidateBindings(grant, app.ClientId, redirectUri, scope, codeVerifier)
                || !OAuthCodeRules.ScopeSet(grant.Scope).IsSubsetOf((app.Scopes ?? []).Append("openid")))
                return OAuthError("invalid_grant", "authorization code binding or verifier mismatch");

            // Never authorize from a cached User snapshot: deletion, disabling and stamp rotation invalidate the grant.
            var user = await _authCenterDbContext.User.AsNoTracking().Include(u => u.Group)
                .FirstOrDefaultAsync(u => u.Id == grant.UserId);
            if (user is null || !OAuthCodeRules.ValidateSubject(grant, user))
                return OAuthError("invalid_grant", "authorization is no longer valid");

            if (user.Group is not null)
            {
                var groupNames = user.Group.Name.Split('/');
                var groupRoles = await _authCenterDbContext.Group.Where(g => groupNames.Contains(g.Name))
                    .Select(g => g.DefaultRoles).AsNoTracking().ToArrayAsync();
                user.Roles = (user.Roles ?? []).Concat(groupRoles.SelectMany(r => r)).Distinct().ToArray();
            }

            var tokenPack = TokenUtil.GenerateCodeToken(code, app.Cert, user, app, RequestUrl, grant.Scope, grant.Nonce);
            // Compare-and-delete is one Redis operation; parallel requests cannot both issue a token.
            if (!await AtomicCache.RemoveStringIfEqualsAsync(database, cacheKey, serializedGrant))
                return OAuthError("invalid_grant", "code invalid or expired");

            await _cache.SetStringAsync($"Login:OAuth:Token:{code}", "1", new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(Math.Max(app.AccessExpiredSecond, app.ExpiredSecond))
            });

            return Json(new
            {
                access_token = tokenPack.AccessToken,
                id_token = tokenPack.IdToken,
                token_type = "Bearer",
                expires_in = app.AccessExpiredSecond,
                scope = grant.Scope
            });
        }

        private JsonResult OAuthError(string error, string description)
        {
            Response.StatusCode = StatusCodes.Status400BadRequest;
            return Json(new { error, error_description = description });
        }

        [HttpPost("introspection", Name = "Oauth introspection api")]
        [HttpPost("introspect")]
        [Authorize(AuthenticationSchemes = BasicAuthorizationHandler.BasicSchemeName, Roles = "app")]
        public async Task<IActionResult> Introspection([FromForm] string? token,
            [FromForm(Name = "token_type_hint")] string? tokenTypeHint)
        {
            Response.Headers.CacheControl = "no-store";
            try
            {
                var app = HttpContext.Items["application"] as Application;
                var claims = TokenUtil.ValidateToken(token ?? string.Empty, app, RequestUrl);
                var jti = claims.FindFirstValue("jti") ?? string.Empty;
                var tokenType = claims.FindFirstValue("token_type") ?? string.Empty;
                // A hint is not trusted to select a cache key or bypass a token-type check.
                var tokenId = TokenUtil.GetTokenId(jti, tokenType);
                if (tokenId is null || tokenType != "access_token"
                    || await _cache.GetStringAsync($"Login:OAuth:Token:{tokenId}") is null)
                    return Json(new { active = false });

                var userId = claims.FindFirstValue("sub");
                var stamp = claims.FindFirstValue("security_stamp");
                var user = await _authCenterDbContext.User.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId);
                if (user is null || user.IsForbidden || string.IsNullOrEmpty(stamp) || stamp != user.SecurityStamp)
                    return Json(new { active = false });

                var tokenObj = new JwtSecurityToken(token);
                return Json(new
                {
                    active = true,
                    sub = tokenObj.Subject,
                    aud = tokenObj.Audiences.FirstOrDefault(),
                    iss = tokenObj.Issuer,
                    jti,
                    token_type = "Bearer",
                    iat = new DateTimeOffset(tokenObj.IssuedAt).ToUnixTimeSeconds(),
                    nbf = new DateTimeOffset(tokenObj.ValidFrom).ToUnixTimeSeconds(),
                    exp = new DateTimeOffset(tokenObj.ValidTo).ToUnixTimeSeconds(),
                    scope = claims.FindFirstValue("scope")
                });
            }
            catch
            {
                return Json(new { active = false });
            }
        }

        [HttpGet("getOAuthRequest", Name = "Get oauth request")]
        public async Task<JSONResult> GetRequest(int id, string type)
        {
            var provider = await _authCenterDbContext.Provider.FindAsync(id);
            if (provider is null || (provider.SubType != "OAuth2"
                && provider.SubType != "OIDC"
                && provider.SubType != "WeChat"))
            {
                return JSONResult.ResponseError("无此提供商");
            }

            var rng = RandomNumberGenerator.Create();
            byte[] bytes = new byte[64];
            rng.GetBytes(bytes);
            var challenge = Base64UrlEncoder.Encode(bytes);
            var challengeMethod = "S256";

            byte[] stateBytes = new byte[32];
            rng.GetBytes(stateBytes);
            var state = Base64UrlEncoder.Encode(stateBytes);

            var tempId = Guid.NewGuid().ToString("N");

            var oidcNonce = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
            var stateValue = provider.SubType == "OIDC"
                ? JsonSerializer.Serialize(new OidcAuthorizationState
                {
                    CodeVerifier = challenge,
                    State = state,
                    Nonce = oidcNonce,
                    ClientId = provider.ClientId ?? string.Empty,
                    RedirectUri = $"{RequestUrl}/auth/callback"
                })
                : $"{challenge},{state}";
            await _cache.SetStringAsync($"Bind:OAuth:{tempId}", stateValue, new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(300)
            });

            // For OAuth2, TokenType is the UserInfo Authorization scheme, not a response type.
            var responseType = provider.SubType == "OIDC" && provider.TokenType == "id_token" ? "id_token" : "code";
            var isWeChat = provider.SubType == "WeChat";
            var authorizationEndpoint = isWeChat && string.IsNullOrWhiteSpace(provider.AuthEndpoint)
                ? WeChat.DefaultAuthorizationEndpoint
                : provider.AuthEndpoint;
            if (string.IsNullOrWhiteSpace(authorizationEndpoint)
                || string.IsNullOrWhiteSpace(provider.ClientId))
            {
                return JSONResult.ResponseError("身份提供商配置不完整");
            }

            var redirectUrl = new UriBuilder(authorizationEndpoint);
            var queryData = new Dictionary<string, string>
            {
                [isWeChat ? "appid" : "client_id"] = provider.ClientId,
                ["redirect_uri"] = $"{RequestUrl}/auth/callback",
                ["response_type"] = responseType
            };

            if (isWeChat)
            {
                queryData["scope"] = string.IsNullOrWhiteSpace(provider.Scopes)
                    ? "snsapi_login"
                    : provider.Scopes;
                redirectUrl.Fragment = "wechat_redirect";
            }
            else
            {
                var challengeBytes = SHA256.HashData(Encoding.UTF8.GetBytes(challenge));
                queryData["code_challenge"] = Base64UrlEncoder.Encode(challengeBytes);
                queryData["code_challenge_method"] = challengeMethod;
                if (!string.IsNullOrWhiteSpace(provider.Scopes))
                {
                    queryData["scope"] = provider.Scopes;
                }
            }

            if (provider.SubType == "OIDC") queryData["nonce"] = oidcNonce;
            queryData.Add("state", state);
            redirectUrl.Query = await new FormUrlEncodedContent(queryData).ReadAsStringAsync();

            return JSONResult.ResponseOk(new
            {
                redirectUrl = redirectUrl.ToString(),
                tempId
            });
        }

    }
}
