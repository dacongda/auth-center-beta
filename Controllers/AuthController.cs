using AuthCenter.Captcha;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Providers.IdProvider;
using AuthCenter.Providers.SMSProvider;
using AuthCenter.Utils;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using AuthCenter.Services;
using StackExchange.Redis;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.IdentityModel.Tokens;
using OtpNet;
using System.ComponentModel.DataAnnotations;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text.Json;

namespace AuthCenter.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuthController(ILogger<UserController> logger, IDistributedCache cache, AuthCenterDbContext authCenterDbContext, IConfiguration configuration,
        IDatabase redis, IVerificationCodeService codes, VerificationDeliveryService delivery) : Controller
    {
        private readonly ILogger<UserController> _logger = logger;
        private readonly IDistributedCache _cache = cache;
        private readonly AuthCenterDbContext _authCenterDbContext = authCenterDbContext;
        private readonly IConfiguration _configuration = configuration;
        private const string RoleDenied = "当前账号角色或群组成员资格不符合应用登录要求";
        private string RequestUrl => ControllerUtils.GetFrontUrl(_configuration, Request);

        [HttpPost("login", Name = "Login")]
        [Authorize(Roles = "admin,user")]
        [EnableRateLimiting("login")]
        [AllowAnonymous]
        public async Task<JSONResult> Login(LoginUser loginUser)
        {
            var responseType = Request.Query["response_type"];
            var clientId = Request.Query["client_id"];

            // fetch organization and default application
            var group = await _authCenterDbContext.PhysicalGroups.Where(g => g.Name == loginUser.GroupName).Include(g => g.DefaultApplication).AsNoTracking().FirstOrDefaultAsync();
            if (group == null)
            {
                return JSONResult.ResponseError("无此群组");
            }

            if (group.ParentId != 0)
            {
                return JSONResult.ResponseError("登陆必须为顶级群组");
            }

            if (group.DefaultApplication == null)
            {
                return JSONResult.ResponseError("需指定默认应用");
            }

            var curApplication = group.DefaultApplication;

            // check MFA
            if (loginUser.IsMfaVerify)
            {
                var challengeKey = $"mfa:verify:{HttpContext.Session.Id}:{loginUser.CaptchaId}";
                var userObjStr = await _cache.GetStringAsync(challengeKey);
                var userObj = ReadTicket(userObjStr);
                var dbUser = userObj is null ? null : await _authCenterDbContext.User.Include(u => u.Group).AsNoTracking().FirstOrDefaultAsync(u => u.Id == userObj.Id);
                if (!MfaPolicy.IsCurrent(userObj, dbUser) || userObj!.LoginType != loginUser.Type
                    || userObj.RequestBinding != GetLoginBinding(loginUser)
                    || !userObj.AllowedMfa.Contains(loginUser.LoginMethod)
                    || !MfaPolicy.AllowedFactors(dbUser!, userObj.FirstFactor).Contains(loginUser.LoginMethod))
                    return JSONResult.ResponseError("MFA认证已失效或验证方式未启用");

                curApplication = await _authCenterDbContext.Application.Include(app => app.Cert)
                    .FirstOrDefaultAsync(app => app.Id == userObj.LoginApplication);
                if (curApplication is null || !UserInGroup(dbUser!, group)
                    || (loginUser.Type == "login" && group.DefaultApplicationId != curApplication.Id))
                    return JSONResult.ResponseError("应用或用户所属组织已变更");
                HttpContext.Features.Get<OperationAudit>()?.Identify(dbUser!);
                if (!await PrepareLoginRolesAsync(loginUser.Type, curApplication, dbUser!))
                    return JSONResult.ResponseError(RoleDenied);
                var attemptKey = $"HuiPass:MfaAttempts:{HttpContext.Session.Id}:{loginUser.CaptchaId}";
                var attempt = (long)await redis.ScriptEvaluateAsync(
                    "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],300) end; return n", [attemptKey]);
                if (attempt > 5)
                {
                    await _cache.RemoveAsync(challengeKey);
                    return JSONResult.ResponseError("MFA尝试次数过多，请重新登录");
                }
                if (!await VerifyMfaAsync(dbUser!, loginUser.LoginMethod, loginUser.Code, loginUser.Password,
                    curApplication.Id, loginUser.CaptchaId))
                    return JSONResult.ResponseError("MFA认证失败");
                if (!await AtomicCache.RemoveStringIfEqualsAsync(redis, challengeKey, userObjStr!))
                    return JSONResult.ResponseError("MFA挑战已使用，请重新登录");

                if (loginUser.TrustMfa)
                    HttpContext.Session.Set($"mfa:trust:{dbUser!.Id}:{dbUser.SecurityStamp}", BitConverter.GetBytes(DateTimeOffset.UtcNow.AddDays(7).Ticks));
                dbUser!.LoginApplication = userObj.LoginApplication;
                return await HandleUserLogin(loginUser, dbUser, group, curApplication, userObj.LoginVia);
            }

            // Thirdpart login
            if (loginUser.Type != "login" && loginUser.Type != "bind")
            {
                curApplication = await _authCenterDbContext.Application.Where(UserLookupRules.ByClientId(clientId.ToString()))
                    .Include(app => app.Cert).AsNoTracking().FirstOrDefaultAsync();
                if (curApplication == null)
                {
                    return JSONResult.ResponseError("应用不存在");
                }

                if (!await LoginApplicationRoute.HasOrganizationAsync(_authCenterDbContext, curApplication, group.Id))
                {
                    return JSONResult.ResponseError("组织不在应用许可列表内");
                }
            }

            // Check login method
            if (!(curApplication.LoginMethods.Any(lm => lm.Name.Equals(loginUser.LoginMethod, StringComparison.OrdinalIgnoreCase))
                || loginUser.LoginMethod == "ThirdPart"))
            {
                return JSONResult.ResponseError("未被允许的登陆方式");
            }

            // Verify captcha
            if (loginUser.LoginMethod != "ThirdPart")
            {
                var captchaVerifyRes = VerifyCaptchaCode(curApplication, loginUser.CaptchaId, loginUser.Code, false);
                if (captchaVerifyRes != "")
                {
                    return JSONResult.ResponseError(captchaVerifyRes);
                }
            }

            // Process passkey
            var verifyPassword = false;
            string? internalUserId = null;
            CachedUser? passkeyTicket = null;
            if (loginUser.LoginMethod == "Passkey")
            {
                passkeyTicket = ReadTicket(await AtomicCache.ConsumeStringAsync(redis, "WebAuthn:login:" + loginUser.Password));
                if (passkeyTicket is null || passkeyTicket.SessionId != HttpContext.Session.Id)
                    return JSONResult.ResponseError("Passkey信息失效");
                internalUserId = passkeyTicket.Id;
                verifyPassword = true;
            }

            // Login through third part
            UserInfo? userInfo = null;
            var loginVia = "default";
            if (loginUser.LoginMethod == "ThirdPart")
            {
                var idProvider = await _authCenterDbContext.Provider.FirstOrDefaultAsync(p => p.Name == loginUser.Code);
                if (idProvider is null)
                {
                    return JSONResult.ResponseError("身份提供商不存在");
                }

                var providerItem = curApplication.ProviderItems.Find(pi => pi.ProviderId == idProvider.Id);
                if (providerItem is null) return JSONResult.ResponseError("应用未启用此身份提供商");
                var idProviderUtil = IIdProvider.GetIdProvider(idProvider, RequestUrl, $"{RequestUrl}/auth/callback", loginUser.CaptchaId, _cache, redis);

                userInfo = await idProviderUtil.getUserInfo(loginUser.Password, loginUser.State, loginUser.TempId);
                var userId = await _authCenterDbContext.UserThirdpartInfos
                    .Where(uti => uti.ProviderName == idProvider.Name && uti.ThirdPartId == userInfo.Id)
                    .Select(uti => uti.UserId).FirstOrDefaultAsync();

                if (loginUser.Type == "bind")
                {
                    userId = User.Identity?.Name;
                }

                if (userId is null)
                {
                    return JSONResult.ResponseError("用户不存在");
                }

                internalUserId = userId;
                loginVia = idProvider.Name;
                verifyPassword = true;
            }

            if (string.IsNullOrEmpty(internalUserId ?? loginUser.Name))
            {
                return JSONResult.ResponseError("用户名为空");
            }

            // Trusted provider/passkey subjects are IDs, never aliases. Public aliases must resolve uniquely.
            var userQuery = _authCenterDbContext.User.Include(u => u.Group).AsNoTracking();
            var user = internalUserId is not null
                ? await userQuery.FirstOrDefaultAsync(UserLookupRules.ById(internalUserId))
                : UserLookupRules.UniqueAlias(await userQuery.Where(UserLookupRules.ByAlias(loginUser.Name)).Take(2).ToListAsync());
            if (user is null || !UserInGroup(user, group))
            {
                return JSONResult.ResponseError("无此用户");
            }
            HttpContext.Features.Get<OperationAudit>()?.Identify(user);

            if (user.IsForbidden || (passkeyTicket is not null && !MfaPolicy.IsCurrent(passkeyTicket, user)))
            {
                return JSONResult.ResponseError("用户已禁用或凭证已失效");
            }

            // Process bind third part
            if (loginUser.Type == "bind")
            {
                if (userInfo == null)
                {
                    return JSONResult.ResponseError("无此用户");
                }

                var userThirdPartInfo = new UserThirdpartInfo
                {
                    ProviderName = loginUser.Code,
                    UserId = user.Id,
                    ThirdPartId = userInfo.Id,
                    ThirdPartName = userInfo.Name,
                };

                var authenticatedUser = HttpContext.Items["user"] as User;
                if (authenticatedUser is null || authenticatedUser.Id != user.Id || authenticatedUser.SecurityStamp != user.SecurityStamp)
                    return JSONResult.ResponseError("请重新登录后绑定");
                await using var transaction = await _authCenterDbContext.Database.BeginTransactionAsync();
                var locked = await _authCenterDbContext.User.Where(u => u.Id == user.Id && u.SecurityStamp == user.SecurityStamp && !u.IsForbidden)
                    .ExecuteUpdateAsync(s => s.SetProperty(u => u.SecurityStamp, user.SecurityStamp));
                if (locked != 1) return JSONResult.ResponseError("用户状态已变化");
                _ = await _authCenterDbContext.AddAsync(userThirdPartInfo);
                await _authCenterDbContext.SaveChangesAsync();
                await transaction.CommitAsync();
                return JSONResult.ResponseOk("成功");
            }

            if (user.ForzenLoginUntil > DateTime.UtcNow)
                return JSONResult.ResponseError("错误尝试过多，请稍后重试");

            var firstFactor = loginUser.LoginMethod;
            if (loginUser.LoginMethod == "Code")
            {
                var type = loginUser.Name.Contains('@') ? "Email" : "SMS";
                if (!UserLookupRules.AllowsLoginCode(curApplication, type))
                    return JSONResult.ResponseError("当前应用不支持此验证码登录方式");
                firstFactor = type;
                verifyPassword = UserLookupRules.MatchesCodeDestination(user, loginUser.Name, type)
                    && await codes.VerifyAsync(loginUser.VerifyId ?? "",
                        new(HttpContext.Session.Id, type, loginUser.Name, "Login", user.Id, curApplication.Id, user.SecurityStamp), loginUser.Password);
            }
            if (loginUser.LoginMethod == "Password")
            {
                try { verifyPassword = user.VerifyPassword(loginUser.Password); }
                catch { verifyPassword = false; }
            }

            var failureKey = $"HuiPass:LoginFailures:{user.Id}:{user.SecurityStamp}";
            if (!verifyPassword)
            {
                var failures = (long)await redis.ScriptEvaluateAsync(
                    "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return n",
                    [failureKey], [Math.Max(1, curApplication.FailLoginForzenMinute) * 60]);
                if (failures >= Math.Max(1, curApplication.FailLoginLimit))
                {
                    var frozenUntil = DateTime.UtcNow.AddMinutes(Math.Max(1, curApplication.FailLoginForzenMinute));
                    await _authCenterDbContext.User.Where(u => u.Id == user.Id && u.SecurityStamp == user.SecurityStamp)
                        .ExecuteUpdateAsync(s => s.SetProperty(u => u.ForzenLoginUntil, frozenUntil));
                }
                return JSONResult.ResponseError("用户名或凭证错误");
            }
            await redis.KeyDeleteAsync(failureKey);
            if (user.ForzenLoginUntil is not null)
                await _authCenterDbContext.User.Where(u => u.Id == user.Id && u.SecurityStamp == user.SecurityStamp)
                    .ExecuteUpdateAsync(s => s.SetProperty(u => u.ForzenLoginUntil, (DateTime?)null));

            // Check after the first factor, before issuing a challenge, accepting MFA trust or creating a session.
            if (!await PrepareLoginRolesAsync(loginUser.Type, curApplication, user))
                return JSONResult.ResponseError(RoleDenied);

            // If user enable MFA, check mfa
            if ((user.EnableEmailMfa || user.EnablePhoneMfa || user.EnableTotpMfa) && loginUser.LoginMethod != "Passkey")
            {
                var trustMfaUntilBytes = HttpContext.Session.Get($"mfa:trust:{user.Id}:{user.SecurityStamp}");
                if (trustMfaUntilBytes is not null)
                {
                    var trustUntil = BitConverter.ToInt64(trustMfaUntilBytes);
                    if (DateTimeOffset.UtcNow.Ticks < trustUntil && !PasswordPolicy.RequiresChange(user, group))
                    {
                        return await HandleUserLogin(loginUser, user, group, curApplication, loginVia);
                    }

                    HttpContext.Session.Remove($"mfa:trust:{user.Id}:{user.SecurityStamp}");
                }

                var avaliableMfa = MfaPolicy.AllowedFactors(user, firstFactor);
                if (avaliableMfa.Length == 0) return JSONResult.ResponseError("没有独立的第二因素，请使用密码或Passkey登录");

                CachedUser cachedUser = new()
                {
                    Id = user.Id,
                    LoginApplication = curApplication.Id,
                    LoginVia = loginVia,
                    SecurityStamp = user.SecurityStamp,
                    SessionId = HttpContext.Session.Id,
                    LoginType = loginUser.Type,
                    FirstFactor = firstFactor,
                    AllowedMfa = avaliableMfa,
                    RequestBinding = GetLoginBinding(loginUser),
                    Email = user.Email ?? "",
                    Phone = user.Phone ?? "",
                };

                var mfaVerifyId = Guid.NewGuid().ToString("N");
                await _cache.SetStringAsync($"mfa:verify:{HttpContext.Session.Id}:{mfaVerifyId}", JsonSerializer.Serialize(cachedUser), new DistributedCacheEntryOptions
                {
                    AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(300),
                });

                HttpContext.Features.Get<OperationAudit>()?.Outcome = "mfaRequired";
                return JSONResult.ResponseOk(new
                {
                    RequireMfa = true,
                    PreferredMfa = avaliableMfa.Contains(user.PreferredMfaType) ? user.PreferredMfaType : avaliableMfa[0],
                    AvaliableMfa = avaliableMfa,
                    MfaVerifyId = mfaVerifyId
                });
            }

            return await HandleUserLogin(loginUser, user, group, curApplication, loginVia);
        }

        private static CachedUser? ReadTicket(string? json)
        {
            if (string.IsNullOrEmpty(json)) return null;
            try { return JsonSerializer.Deserialize<CachedUser>(json); }
            catch (JsonException) { return null; }
        }

        private static bool UserInGroup(User user, Group group) => GroupHierarchy.RootId(user) == group.Id;

        private async Task<bool> PrepareLoginRolesAsync(string type, Application app, User user)
        {
            // A console sign-in uses the group's default application and produces no protocol claims.
            if (type == "login") return await ApplicationRolePolicy.MatchesRulesAsync(_authCenterDbContext, app, user);
            if (await ApplicationRolePolicy.AuthorizedRolesAsync(_authCenterDbContext, app, user) is not { } roles) return false;
            user.Roles = roles;
            return true;
        }

        private string GetLoginBinding(LoginUser request)
        {
            var query = string.Join("&", Request.Query.OrderBy(k => k.Key, StringComparer.Ordinal)
                .Select(k => Uri.EscapeDataString(k.Key) + "=" + Uri.EscapeDataString(k.Value.ToString())));
            return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(request.GroupName + "\n" + request.Type + "\n" + query)));
        }

        private async Task<bool> VerifyMfaAsync(User user, string type, string code, string verifyId, int applicationId, string challengeId)
        {
            if (type == "TOTP" && user.EnableTotpMfa && !string.IsNullOrEmpty(user.TotpSecret))
            {
                try
                {
                    var totp = new Totp(Base32Encoding.ToBytes(user.TotpSecret));
                    if (!totp.VerifyTotp(code, out var step, VerificationWindow.RfcSpecifiedNetworkDelay)) return false;
                    return await redis.StringSetAsync($"HuiPass:TotpUsed:{user.Id}:{user.SecurityStamp}:{step}", "1", TimeSpan.FromMinutes(2), When.NotExists);
                }
                catch (ArgumentException) { return false; }
            }
            if ((type == "Email" && user.EnableEmailMfa) || (type == "SMS" && user.EnablePhoneMfa))
                return await codes.VerifyAsync(verifyId,
                    new(HttpContext.Session.Id, type, type == "Email" ? user.Email ?? "" : user.Phone ?? "", "Mfa",
                        user.Id, applicationId, user.SecurityStamp, challengeId), code);
            if (type == "RecoveryCode" && MfaPolicy.VerifyRecoveryCode(code, user.RecoveryCode))
            {
                var stored = user.RecoveryCode;
                return await _authCenterDbContext.User.Where(MfaWriteRules.CurrentAccount(user.Id, user.SecurityStamp)).Where(u => u.RecoveryCode == stored)
                    .ExecuteUpdateAsync(s => s.SetProperty(u => u.RecoveryCode, "")) == 1;
            }
            return false;
        }

        private async Task<JSONResult> HandleUserLogin(LoginUser loginUser, User user, Group group, Application application, string loginVia)
        {
            if (loginUser.Type is not ("login" or "oauth" or "saml" or "cas"))
                return JSONResult.ResponseError("登陆类型错误");
            string clientIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "";

            var userSession = new UserSession
            {
                UserId = user.Id,
                LoginType = loginUser.Type,
                LoginMethod = loginUser.LoginMethod,
                LoginApplication = application.Name ?? "",
                LoginIp = clientIp,
                LoginVia = loginVia,
                ExpiredAt = DateTime.UtcNow.AddSeconds(application.ExpiredSecond)
            };

            var responseType = Request.Query["response_type"].ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (loginUser.Type == "oauth" && (Request.Query["redirect_uri"].Count != 1
                || !RedirectUriPolicy.IsAllowed(Request.Query["redirect_uri"], application.RedirectUrls)
                || responseType.Length == 0 || responseType.Any(t => t is not ("code" or "id_token" or "token"))
                || !OAuthCodeRules.ValidatePkceChallenge(Request.Query["code_challenge"], Request.Query["code_challenge_method"])))
                return JSONResult.ResponseError("授权请求、PKCE或回调地址错误");
            if (loginUser.Type == "cas" && (Request.Query["service"].Count != 1
                || !RedirectUriPolicy.IsAllowed(Request.Query["service"], application.RedirectUrls)))
                return JSONResult.ResponseError("目标地址不在许可地址内");

            if (PasswordPolicy.RequiresChange(user, group))
            {
                // This challenge is not a login session or a protocol grant.
                var id = Guid.NewGuid().ToString("N");
                var ticket = new InitialPasswordTicket(user.Id, user.SecurityStamp, HttpContext.Session.Id, group.Id);
                await _cache.SetStringAsync($"Login:PasswordChange:{id}", JsonSerializer.Serialize(ticket),
                    new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5) });
                HttpContext.Features.Get<OperationAudit>()?.Outcome = "passwordChangeRequired";
                return JSONResult.ResponseOk(new { RequirePasswordChange = true, PasswordChangeId = id, group.PasswordMinLength, group.PasswordRequiredCharacters });
            }
            string accessToken = "";

            // Separate management/protocol session entities: a tracked primary key must never be rewritten.
            if (loginUser.Type == "login" || User.Identity?.Name != user.Id) {
                accessToken = user.Id.ToString() + ":" + Guid.NewGuid().ToString();

                CachedUser cachedUser = new CachedUser
                {
                    Id = user.Id,
                    LoginApplication = application.Id,
                    LoginVia = loginVia,
                    SecurityStamp = user.SecurityStamp,
                };

                await _cache.SetStringAsync($"Login:Auth:{accessToken}", JsonSerializer.Serialize(cachedUser), new DistributedCacheEntryOptions
                {
                    AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(Math.Max(1, application.ExpiredSecond)),
                });

                _authCenterDbContext.UserSessions.Add(new UserSession
                {
                    SessionId = accessToken, LoginToken = accessToken, UserId = user.Id, LoginType = "login",
                    LoginMethod = loginUser.LoginMethod, LoginApplication = application.Name ?? "", LoginVia = loginVia,
                    LoginIp = clientIp, ExpiredAt = userSession.ExpiredAt
                });
                await _authCenterDbContext.SaveChangesAsync();
            }

            if (loginUser.Type == "login")
            {
                return JSONResult.ResponseOk(
                    new LoginResult()
                    {
                        AccessToken = accessToken
                    });
            }

            if (loginUser.Type == "oauth")
            {
                // Oauth / oidc login
                var redirectUrl = Request.Query["redirect_uri"];
                var scope = Request.Query["scope"].ToString();
                var state = Request.Query["state"].ToString();
                var nonce = Request.Query["nonce"].ToString();

                Dictionary<string, string> dict = [];

                var code = Guid.NewGuid().ToString();
                code = Base64UrlEncoder.Encode(code).Replace("-", "X");

                if (responseType.Contains("code"))
                {
                    var codeChallengeMethod = Request.Query["code_challenge_method"];
                    var codeChallenge = Request.Query["code_challenge"];

                    var grantedScopes = scope.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                        .Intersect((application.Scopes ?? []).Append("openid"), StringComparer.Ordinal);
                    await _cache.SetStringAsync($"Login:OAuth:Code:{code}", JsonSerializer.Serialize(new OAuthAuthorizationCode
                    {
                        ClientId = application.ClientId ?? "", RedirectUri = redirectUrl.ToString(),
                        Scope = string.Join(' ', grantedScopes), Nonce = nonce,
                        CodeChallenge = codeChallenge.ToString(), CodeChallengeMethod = codeChallengeMethod.ToString(),
                        UserId = user.Id, SecurityStamp = user.SecurityStamp
                    }), new DistributedCacheEntryOptions
                    {
                        AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(120),
                    });

                    dict["code"] = code;
                }

                if (responseType.Contains("id_token") || responseType.Contains("token"))
                {
                    var tokenPack = TokenUtil.GenerateCodeToken(code, application.Cert!, user, application, RequestUrl, scope, nonce,
                        includeIdToken: responseType.Contains("id_token"), includeAccessToken: responseType.Contains("token"), includeRefreshToken: false);
                    if (responseType.Contains("id_token"))
                    {
                        dict["id_token"] = tokenPack.IdToken ?? "";
                    }

                    if (responseType.Contains("token"))
                    {
                        dict["token"] = tokenPack.AccessToken ?? "";
                    }

                    await _cache.SetStringAsync($"Login:OAuth:Token:{code}", "1", new DistributedCacheEntryOptions
                    {
                        AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(Math.Max(application.AccessExpiredSecond, application.ExpiredSecond)),
                    });
                }

                userSession.SessionId = code;
                userSession.LoginToken = "";

                _authCenterDbContext.UserSessions.Add(userSession);
                await _authCenterDbContext.SaveChangesAsync();

                if (!string.IsNullOrEmpty(accessToken))
                {
                    dict.Add("accessToken", accessToken);
                }

                return JSONResult.ResponseOk(dict);
            }
            else if (loginUser.Type == "saml")
            {
                // SAML login
                var rawSamlRequest = Request.Query["SAMLRequest"];
                var rawRelayState = Request.Query["RelayState"];
                var samlBinding = "";
                if (String.IsNullOrEmpty(rawSamlRequest))
                {
                    var samlId = Request.Query["samlId"];
                    var rawQuery = await _cache.GetStringAsync($"Login:SAML:SAMLID:{samlId}");
                    if (rawQuery is null)
                    {
                        return JSONResult.ResponseError("请求参数错误");
                    }
                    rawSamlRequest = rawQuery.Split("|")[0];
                    rawRelayState = rawQuery.Split("|")[1];
                    samlBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
                }

                var samlRequest = SamlUtil.ParseSamlRequest(rawSamlRequest.ToString());

                if (!application.SamlAudiences.Contains(samlRequest.Issuer))
                {
                    return JSONResult.ResponseError("请求issuer不在许可名单内");
                }

                var respId = Guid.NewGuid().ToString("N");

                foreach (var item in application.SamlRedirects)
                {
                    if (item.Issuer == samlRequest.Issuer)
                    {
                        samlRequest.Issuer = item.Issuer;
                        samlRequest.AssertionConsumerServiceURL = item.RedirectUrl;
                    }
                }

                var allowedAcs = (application.RedirectUrls ?? []).Concat(application.SamlRedirects
                    .Where(r => r.Issuer == samlRequest.Issuer).Select(r => r.RedirectUrl));
                if (!RedirectUriPolicy.IsAllowed(samlRequest.AssertionConsumerServiceURL, allowedAcs))
                    return JSONResult.ResponseError("目标地址不在许可地址内");

                var samlResponse = SamlUtil.GetSAMLResponse(user, application, RequestUrl,
                    RequestUrl, samlRequest.AssertionConsumerServiceURL ?? "",
                    samlRequest.Issuer, respId, application.SamlEncrypt, samlRequest.ID);

                userSession.SessionId = respId;
                userSession.LoginToken = "";

                _authCenterDbContext.UserSessions.Add(userSession);
                await _authCenterDbContext.SaveChangesAsync();

                if (samlRequest.ProtocolBinding != "")
                {
                    samlBinding = samlRequest.ProtocolBinding;
                }

                return JSONResult.ResponseOk(new
                {
                    accessToken,
                    samlResponse,
                    relayState = rawRelayState,
                    samlBindingType = samlBinding,
                    redirectUrl = samlRequest.AssertionConsumerServiceURL
                });
            }
            else if (loginUser.Type == "cas")
            {
                var service = Request.Query["service"];
                var st = $"ST-{Guid.NewGuid().ToString("N").ToUpper()}";
                var pgtiou = $"PGTIOU-{Guid.NewGuid().ToString("N").ToUpper()}";
                var casResp = CasUtils.GenerateServiceResponse(user, pgtiou, service, loginUser.RememberMe);

                var storeVal = new CasServiceTicket(st, application.ClientId ?? "", loginUser.GroupName, service.ToString(), user.SecurityStamp, casResp);
                var storeValJson = JsonSerializer.Serialize(storeVal);

                await _cache.SetStringAsync($"Login:CAS:ST:{st}", storeValJson, new DistributedCacheEntryOptions
                {
                    AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(application.AccessExpiredSecond)
                });

                return JSONResult.ResponseOk(new { st, accessToken });
            }

            return JSONResult.ResponseError("登陆类型错误");
        }
        
        private sealed record InitialPasswordTicket(string UserId, string SecurityStamp, string SessionId, int GroupId);

        [HttpPost("changeInitialPassword", Name = "ChangeInitialPassword")]
        [AllowAnonymous]
        [EnableRateLimiting("passwordChange")]
        public async Task<JSONResult> ChangeInitialPassword(ChangeInitialPasswordRequest request)
        {
            const string expired = "改密验证已失效，请重新登录";
            if (!Guid.TryParseExact(request.PasswordChangeId, "N", out _)) return JSONResult.ResponseError(expired);
            var key = $"Login:PasswordChange:{request.PasswordChangeId}";
            var cached = await _cache.GetStringAsync(key);
            var ticket = cached is null ? null : JsonSerializer.Deserialize<InitialPasswordTicket>(cached);
            if (ticket is null || ticket.SessionId != HttpContext.Session.Id) return JSONResult.ResponseError(expired);

            var user = await _authCenterDbContext.User.AsNoTracking().Include(u => u.Group).FirstOrDefaultAsync(u => u.Id == ticket.UserId);
            if (user is null || !AccountSecurity.IsCurrent(user, ticket.SecurityStamp) || GroupHierarchy.RootId(user) != ticket.GroupId)
                return JSONResult.ResponseError(expired);
            var group = await _authCenterDbContext.PhysicalGroups.AsNoTracking().FirstOrDefaultAsync(g => g.Id == ticket.GroupId && g.ParentId == 0);
            if (group is null || !PasswordPolicy.RequiresChange(user, group)) return JSONResult.ResponseError(expired);
            HttpContext.Features.Get<OperationAudit>()?.Identify(user);

            string passwordHash;
            try { passwordHash = AccountSecurity.HashPassword(request.NewPassword, group.PasswordMinLength, user, group.PasswordRequiredCharacters); }
            catch (ValidationException exception) { return JSONResult.ResponseError(exception.Message); }
            if (!await AtomicCache.RemoveStringIfEqualsAsync(redis, key, cached!)) return JSONResult.ResponseError(expired);

            return await SavePersonalPasswordAsync(user, passwordHash)
                ? JSONResult.ResponseOk("密码已修改，请使用新密码重新登录")
                : JSONResult.ResponseError(expired);
        }

        [HttpPost("register", Name = "Register user")]
        public async Task<JSONResult> Register(RegisterUser registerUser)
        {
            // 获取组织与app
            var group = await _authCenterDbContext.PhysicalGroups.Where(g => g.Name == registerUser.GroupName).Include(g => g.DefaultApplication).AsNoTracking().FirstOrDefaultAsync();
            if (group == null)
            {
                return JSONResult.ResponseError("无此群组");
            }

            if (group.DisableSignup)
            {
                return JSONResult.ResponseError("此应用禁止注册");
            }

            if (group.ParentId != 0)
            {
                return JSONResult.ResponseError("登陆必须为顶级群组");
            }

            if (group.DefaultApplication == null)
            {
                return JSONResult.ResponseError("需指定默认应用");
            }

            var curApplication = group.DefaultApplication;

            var captchaVerifyRes = VerifyCaptchaCode(curApplication, registerUser.CaptchaId, registerUser.Code, false);
            if (captchaVerifyRes != "")
            {
                return JSONResult.ResponseError(captchaVerifyRes);
            }

            // Check if user exist
            if (await _authCenterDbContext.User.Where(u => u.Id == registerUser.Id || (u.Email != null && u.Email == registerUser.Email) || (u.Phone != null && u.Phone == registerUser.Phone)).AnyAsync())
            {
                return JSONResult.ResponseError("已有用户用此ID注册或邮箱/手机冲突");
            }

            User user = new() { Id = registerUser.Id, Name = registerUser.Name, Email = registerUser.Email, Phone = registerUser.Phone, GroupId = group.Id };
            try { PasswordPolicy.Validate(registerUser.Password, group.PasswordMinLength, requiredCharacters: group.PasswordRequiredCharacters); }
            catch (ValidationException exception) { return JSONResult.ResponseError(exception.Message); }

            // Check email code if email provider exist and enable Register check
            var emailProviderItem = curApplication.ProviderItems.Where(pItem => pItem.Type == "Email").FirstOrDefault();
            if (emailProviderItem != null && emailProviderItem.Rule.Contains("Register"))
            {
                if (!await codes.VerifyAsync(registerUser.EmailVerifyId,
                    new(HttpContext.Session.Id, "Email", registerUser.Email ?? "", "Register", "", curApplication.Id), registerUser.EmailVerifyCode))
                {
                    return JSONResult.ResponseError("邮箱验证失败");
                }

                user.EmailVerified = true;
            }

            // Check if phone code if phone provider exist and enable Register check
            var phoneProviderItem = curApplication.ProviderItems.FirstOrDefault(pItem => pItem.Type == "SMS" || pItem.Type == "Phone");
            if (phoneProviderItem != null && phoneProviderItem.Rule.Contains("Register"))
            {
                if (!await codes.VerifyAsync(registerUser.PhoneVerifyId,
                    new(HttpContext.Session.Id, "SMS", registerUser.Phone ?? "", "Register", "", curApplication.Id), registerUser.PhoneVerifyCode))
                {
                    return JSONResult.ResponseError("手机验证失败");
                }

                user.PhoneVerified = true;
            }

            // Group roles are inherited dynamically. Copying them here would survive later moves and revocations.
            user.Password = BCrypt.Net.BCrypt.HashPassword(registerUser.Password);
            _authCenterDbContext.User.Add(user);
            await _authCenterDbContext.SaveChangesAsync();
            HttpContext.Features.Get<OperationAudit>()?.Identify(user, group.Id);

            return JSONResult.ResponseOk();
        }

        [HttpPost("logout", Name = "Logout")]
        [Authorize(Roles = "admin,user")]
        [AllowAnonymous]
        public async Task<IActionResult> Logout()
        {
            var token = Request.Headers.Authorization.ToString();

            if (string.IsNullOrEmpty(token))
            {
                return Json(JSONResult.ResponseError("注销失败"));
            }
            
            if (token.Split(" ").Length == 2)
            {
                Response.Headers.CacheControl = "no-store";

                if (String.IsNullOrEmpty(Request.Form["id_token_hint"]))
                {
                    Response.StatusCode = 400;
                    return Json(new
                    {
                        error = "invalid_request",
                        error_description = "empty id token"
                    });
                }

                var app = HttpContext.Items["application"] as Application;
                var claims = TokenUtil.ValidateToken(token, app, Request.GetDisplayUrl());
                var jti = claims.FindFirstValue("jit") ?? "";
                var tokenId = jti.Split("-")[0];

                if (token.StartsWith("Bearer"))
                {
                    var tokenIdHeader = HttpContext.Items["tokenId"] as string ?? "";

                    if (tokenIdHeader != tokenId)
                    {
                        Response.StatusCode = 400;
                        return Json(new
                        {
                            error = "invalid_token",
                            error_description = "Token not belongs to current user"
                        });
                    }
                }

                var tokenAffected = await _authCenterDbContext.UserSessions.Where(us => us.SessionId == tokenId).ExecuteDeleteAsync();
                if (tokenAffected == 0)
                {
                    Response.StatusCode = 400;
                    return Json(new
                    {
                        error = "invalid_token",
                        error_description = "Fail due to db error"
                    });
                }
                await _cache.RemoveAsync($"Login:OAuth:Token:{token}");

                var redirectUrl = Request.Form["post_logout_redirect_uri"];
                if (!String.IsNullOrEmpty(redirectUrl))
                {
                    if (redirectUrl.Count != 1 || !RedirectUriPolicy.IsAllowed(redirectUrl, app?.RedirectUrls))
                    {
                        Response.StatusCode = 400;
                        return Json(new
                        {
                            error = "invalid_token",
                            error_description = "redirect url not in allow list"
                        });
                    }

                    var parsedRedirectUrl = new Uri(redirectUrl!);
                    var redirect = new UriBuilder(parsedRedirectUrl);
                    var state = Request.Form["state"].FirstOrDefault();
                    if (!String.IsNullOrEmpty(state))
                    {
                        var queryBuilder = new QueryBuilder(QueryHelpers.ParseQuery(parsedRedirectUrl.Query));
                        queryBuilder.Add("state", state);
                        redirect.Query = queryBuilder.ToString();
                    }

                    return Redirect(redirect.ToString());
                }

                return Ok();
            }

            var affected = await _authCenterDbContext.UserSessions.Where(us => us.SessionId == token).ExecuteDeleteAsync();
            if (affected == 0)
            {
                return Json(JSONResult.ResponseError("注销失败"));
            }
            await _cache.RemoveAsync($"Login:Auth:{token}");

            return Json(JSONResult.ResponseOk());
        }

        [HttpPost("verifyUser", Name = "VerifyUser")]
        [Authorize(Roles = "admin,user")]
        [EnableRateLimiting("userVerify")]
        public async Task<JSONResult> VerifyUser(LoginUser loginUser)
        {
            if (loginUser.Type is not ("MFA" or "Email" or "Phone" or "Password")) return JSONResult.ResponseError("未知操作类型");
            var currentUser = await _authCenterDbContext.User.AsNoTracking().FirstOrDefaultAsync(u => u.Id == User.Identity!.Name);
            if (currentUser is null || currentUser.IsForbidden) return JSONResult.ResponseError("用户不可用");
            if (loginUser.LoginMethod == "Password")
            {
                try
                {
                    if (!currentUser.VerifyPassword(loginUser.Password))
                    {
                        return JSONResult.ResponseError("认证失败");
                    }
                }
                catch
                {
                    return JSONResult.ResponseError("认证失败");
                }

            }
            else if (loginUser.LoginMethod == "Passkey")
            {
                var passkey = ReadTicket(await AtomicCache.ConsumeStringAsync(redis, "WebAuthn:verify:" + loginUser.Password));
                if (!MfaPolicy.IsCurrent(passkey, currentUser) || passkey!.SessionId != HttpContext.Session.Id)
                    return JSONResult.ResponseError("认证失败");
            }
            else
            {
                return JSONResult.ResponseError("未知的验证方式");
            }

            var authId = Base64UrlEncoder.Encode(Guid.NewGuid().ToByteArray());
            var keyId = $"Auth:Verify:{loginUser.Type}:{authId}";
            await _cache.SetStringAsync(keyId, JsonSerializer.Serialize(new CachedUser
            {
                Id = currentUser.Id, SecurityStamp = currentUser.SecurityStamp, SessionId = HttpContext.Session.Id,
                LoginApplication = (HttpContext.Items["user"] as User)?.LoginApplication ?? 0
            }), new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(120),
            });

            return JSONResult.ResponseOk(new { verifyId = authId });
        }

        [HttpPost("sendVerificationCode", Name = "SendVerificationCode")]
        [AllowAnonymous]
        public async Task<JSONResult> SendVerificationCode(VerificationCodeRequest request)
        {
            var type = VerificationCodeService.NormalizeType(request.AuthType);
            if (type.Length == 0) return JSONResult.ResponseError("验证类型错误");
            var purpose = request.Purpose;
            var destination = request.Destination.Trim();
            var currentUser = HttpContext.Items["user"] as User;
            var applicationId = request.ApplicationId;
            var challengeId = "";
            if (!string.IsNullOrEmpty(request.VerifyId))
            {
                var challenge = ReadTicket(await _cache.GetStringAsync($"mfa:verify:{HttpContext.Session.Id}:{request.VerifyId}"));
                var user = challenge is null ? null : await _authCenterDbContext.User.AsNoTracking().Include(u => u.Group)
                    .FirstOrDefaultAsync(u => u.Id == challenge.Id);
                if (!MfaPolicy.IsCurrent(challenge, user) || !challenge!.AllowedMfa.Contains(type)
                    || !MfaPolicy.AllowedFactors(user!, challenge.FirstFactor).Contains(type))
                    return JSONResult.ResponseError("验证Id错误或此因素未启用");
                currentUser = user;
                purpose = "Mfa";
                challengeId = request.VerifyId;
                applicationId = challenge.LoginApplication;
                destination = type == "Email" ? user!.Email ?? "" : user!.Phone ?? "";
            }
            else if (purpose is "ChangeEmail" or "ChangePhone")
            {
                if (currentUser is null || (purpose == "ChangeEmail" ? type != "Email" : type != "SMS"))
                    return JSONResult.ResponseError("请先登录并选择正确操作");
                applicationId = currentUser.LoginApplication;
            }
            else if (purpose is not ("Login" or "Register")) return JSONResult.ResponseError("验证码用途错误");

            if (string.IsNullOrWhiteSpace(destination)
                || (type == "Email" ? !new EmailAddressAttribute().IsValid(destination) : !new PhoneAttribute().IsValid(destination)))
                return JSONResult.ResponseError("目的地址错误");
            var app = applicationId is null ? null : await _authCenterDbContext.Application.FindAsync(applicationId);
            if (app is null) return JSONResult.ResponseError("未指定有效应用");

            if (purpose == "Login")
            {
                currentUser = UserLookupRules.UniqueAlias(await _authCenterDbContext.User.Include(u => u.Group).AsNoTracking()
                    .Where(UserLookupRules.ByAlias(destination)).Take(2).ToListAsync());
                if (currentUser is null || !UserLookupRules.MatchesCodeDestination(currentUser, destination, type) || currentUser.IsForbidden
                    || !UserLookupRules.AllowsLoginCode(app, type)
                    || !await ApplicationRolePolicy.MatchesRulesAsync(_authCenterDbContext, app, currentUser))
                    return JSONResult.ResponseError("用户不可用或不允许验证码登录");
            }
            if (purpose == "Mfa" && !await ApplicationRolePolicy.MatchesRulesAsync(_authCenterDbContext, app, currentUser!))
                return JSONResult.ResponseError(RoleDenied);
            if (purpose == "Register") currentUser = null;
            if (currentUser is not null && HttpContext.Features.Get<OperationAudit>() is { UserId: null } audit)
                audit.Identify(currentUser);
            var captchaError = VerifyCaptchaCode(app, request.CaptchaId, request.CaptchaCode, true);
            if (captchaError != "") return JSONResult.ResponseError(captchaError);
            var providerItem = app.ProviderItems.FirstOrDefault(p => VerificationCodeService.NormalizeType(p.Type ?? "") == type);
            var provider = providerItem is null ? null : await _authCenterDbContext.Provider.FindAsync(providerItem.ProviderId);
            if (provider is null) return JSONResult.ResponseError("无相应提供商");
            var result = await delivery.SendAsync(provider, new(HttpContext.Session.Id, type, destination, purpose,
                currentUser?.Id ?? "", app.Id, currentUser?.SecurityStamp ?? "", challengeId), HttpContext.RequestAborted);
            return result.Success ? JSONResult.ResponseOk(new { mfaEnableId = result.Id }) : JSONResult.ResponseError(result.Error);
        }

        [HttpPost("sendForgetPasswordLink", Name = "SendForgetPasswordLink")]
        [AllowAnonymous]
        public async Task<JSONResult> SendForgetPasswordLink(VerificationCodeRequest request)
        {
            var emailVerifier = new EmailAddressAttribute();
            if (!emailVerifier.IsValid(request.Destination))
            {
                return JSONResult.ResponseError("邮件地址不正确");
            }

            var app = await _authCenterDbContext.Application.Where(a => a.Id == request.ApplicationId).Include(a => a.Cert).FirstOrDefaultAsync();
            if (app == null)
            {
                return JSONResult.ResponseError("应用不存在");
            }
            var res = VerifyCaptchaCode(app, request.CaptchaId, request.CaptchaCode, true);
            if (res != "")
            {
                return JSONResult.ResponseError(res);
            }

            var mProviderItem = (from pItem in app.ProviderItems
                                 where pItem.Type == "Email" && pItem.Rule.Contains("ForgetPassword")
                                 select pItem).FirstOrDefault();
            if (mProviderItem == null)
            {
                return JSONResult.ResponseError("邮件提供商不存在或不支持忘记密码");
            }

            var mProvider = await _authCenterDbContext.Provider.FindAsync(mProviderItem.ProviderId);
            if (mProvider == null)
            {
                return JSONResult.ResponseError("邮件提供商不存在或不支持忘记密码");
            }

            var user = await _authCenterDbContext.User.Where(u => u.Email == request.Destination).Include(u => u.Group).FirstOrDefaultAsync();
            if (user == null || !(LoginApplicationRoute.AllowsUser(app, user)
                || ApplicationRolePolicy.IsVirtualMember(app, user)))
            {
                return JSONResult.ResponseError("用户不存在");
            }

            var rootId = GroupHierarchy.RootId(user);
            var root = await _authCenterDbContext.PhysicalGroups.Where(g => g.Id == rootId && g.ParentId == 0)
                .Select(g => g.Name).FirstOrDefaultAsync();
            if (root == null) return JSONResult.ResponseError("用户不存在");
            if (HttpContext.Features.Get<OperationAudit>() is { UserId: null } audit) audit.Identify(user);

            var tokenId = Guid.NewGuid().ToString();
            var cert = app.Cert!;
            var certKey = ProtocolKeys.CreateSigningKey(cert);

            var signingCredentials = new SigningCredentials(certKey, $"{cert.CryptoAlgorithm}{cert.CryptoSHASize}");

            app.AccessExpiredSecond = 300;
            var forgetToken = TokenUtil.GenerateToken(tokenId, user, app, signingCredentials, "forget_password", [], RequestUrl, "");

            await _cache.SetStringAsync($"Login:Forget:Token:{tokenId}", JsonSerializer.Serialize(new CachedUser
            { Id = user.Id, SecurityStamp = user.SecurityStamp, LoginApplication = app.Id }), new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(300)
            });

            var resetLink = $"{RequestUrl}/auth/confirm-forget/{Uri.EscapeDataString(root)}?token={forgetToken}";
            var body = mProvider.LinkBody?.Replace("%link%", resetLink) ?? "";

            bool sent;
            try
            {
                sent = await EmailUtils.SendEmailAsync(mProvider.ConfigureUrl!,
                    mProvider.Port!.Value,
                    mProvider.EnableSSL!.Value,
                    mProvider.ClientId!,
                    mProvider.ClientSecret!,
                    request.Destination,
                    mProvider.Subject!,
                    body, HttpContext.RequestAborted);
            }
            catch (OperationCanceledException) when (HttpContext.RequestAborted.IsCancellationRequested)
            {
                await _cache.RemoveAsync($"Login:Forget:Token:{tokenId}");
                throw;
            }
            catch (Exception exception)
            {
                _logger.LogWarning(exception, "发送密码重置邮件失败");
                sent = false;
            }
            if (!sent)
            {
                await _cache.RemoveAsync($"Login:Forget:Token:{tokenId}");
                return JSONResult.ResponseError("邮件发送失败，请稍后重试");
            }

            return JSONResult.ResponseOk();
        }

        [HttpPost("resetPassword", Name = "ResetPassword")]
        [AllowAnonymous]
        public async Task<JSONResult> ResetPassword(ResetPasswordRequest request)
        {
            JwtSecurityToken token;
            try { token = new JwtSecurityToken(request.ResetToken); }
            catch (ArgumentException) { return JSONResult.ResponseError("链接已失效"); }
            var jti = token.Id;
            var key = $"Login:Forget:Token:{jti}";
            var cached = await _cache.GetStringAsync(key);
            var ticket = ReadTicket(cached);
            var app = await _authCenterDbContext.Application.Include(a => a.Cert).FirstOrDefaultAsync(a => a.ClientId == token.Audiences.FirstOrDefault());
            try
            {
                var claims = TokenUtil.ValidateToken(request.ResetToken, app, RequestUrl);
                if (claims.FindFirstValue("token_type") != "forget_password") return JSONResult.ResponseError("令牌用途错误");
            }
            catch { return JSONResult.ResponseError("链接已失效"); }
            var user = await _authCenterDbContext.User.AsNoTracking().Include(u => u.Group).FirstOrDefaultAsync(u => u.Id == token.Subject);
            if (!MfaPolicy.IsCurrent(ticket, user) || ticket!.LoginApplication != app!.Id
                || !(LoginApplicationRoute.AllowsUser(app, user!)
                    || ApplicationRolePolicy.IsVirtualMember(app, user!))
                || token.Claims.FirstOrDefault(c => c.Type == "security_stamp")?.Value != user!.SecurityStamp)
                return JSONResult.ResponseError("链接已失效");
            HttpContext.Features.Get<OperationAudit>()?.Identify(user!);
            var policy = await PasswordPolicy.SettingsAsync(_authCenterDbContext, user!.GroupId);
            string passwordHash;
            try { passwordHash = AccountSecurity.HashPassword(request.Password, policy.MinimumLength, user, policy.RequiredCharacters); }
            catch (ValidationException exception) { return JSONResult.ResponseError(exception.Message); }
            if (!await AtomicCache.RemoveStringIfEqualsAsync(redis, key, cached!)) return JSONResult.ResponseError("链接已使用");

            return await SavePersonalPasswordAsync(user, passwordHash)
                ? JSONResult.ResponseOk("密码已重置，所有旧会话已失效，请重新登录")
                : JSONResult.ResponseError("重置失败，请重新申请链接");
        }

        private async Task<bool> SavePersonalPasswordAsync(User user, string passwordHash)
        {
            var nextStamp = Guid.NewGuid().ToString("N");
            await using var transaction = await _authCenterDbContext.Database.BeginTransactionAsync();
            var affected = await _authCenterDbContext.User.Where(u => u.Id == user.Id && !u.IsForbidden && u.SecurityStamp == user.SecurityStamp)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.Password, passwordHash).SetProperty(u => u.PasswordIsInitial, false)
                    .SetProperty(u => u.SecurityStamp, nextStamp).SetProperty(u => u.UpdatedAt, DateTime.UtcNow));
            if (affected != 1) return false;
            await _authCenterDbContext.UserSessions.Where(s => s.UserId == user.Id).ExecuteDeleteAsync();
            await transaction.CommitAsync();
            return true;
        }

        private string VerifyCaptchaCode(Application app, string captchaId, string captchaCode, bool mustVerify)
        {
            var captchaItems = (from pItem in app.ProviderItems
                                where pItem.Type == "Captcha"
                                select pItem).ToList();


            if (captchaItems.Count == 0)
            {
                return mustVerify ? "为保证安全，发送验证码必须指定一个验证码提供商" : "";
            }


            if (captchaId == "" && captchaCode == "")
            {
                return "需要填写验证码";
            }

            var captchaItem = captchaItems.First();
            var cProvider = _authCenterDbContext.Provider.Find(captchaItem.ProviderId);
            if (cProvider == null)
            {
                return "验证码提供商失效";
            }

            var captchaProvider = ICaptchaProvider.GetCaptchaProvider(cProvider, _cache);
            if (!captchaProvider.VerifyCode(captchaId, captchaCode, HttpContext.Connection.RemoteIpAddress?.ToString() ?? ""))
            {
                return "验证码错误";
            }

            return "";
        }

        [HttpPost("revokeToken", Name = "Revoke user token")]
        [Authorize(Roles = "admin,user")]
        public async Task<JSONResult> RevokeSession([FromBody] dynamic data)
        {
            dynamic dynParam = Newtonsoft.Json.JsonConvert.DeserializeObject(Convert.ToString(data));
            var sessionId = (string)dynParam.sessionId;
            if (sessionId == null)
            {
                return JSONResult.ResponseError("参数校验失败");
            }

            var userSession = await _authCenterDbContext.UserSessions.FindAsync(sessionId);
            if (userSession == null)
            {
                return JSONResult.ResponseError("删除失败");
            }

            if (userSession.UserId != User.Identity?.Name && !ManagementScope.Current(HttpContext).IsPlatform)
            {
                return JSONResult.ResponseError("删除失败");
            }

            HttpContext.Features.Get<OperationAudit>()?.TargetId = userSession.UserId;
            _authCenterDbContext.UserSessions.Remove(userSession);

            if (userSession.LoginType == "login")
            {
                await _cache.RemoveAsync($"Login:Auth:{sessionId}");
            }
            else if (userSession.LoginType == "oauth")
            {
                await _cache.RemoveAsync($"Login:OAuth:Token:{sessionId}");
            }

            _ = await _authCenterDbContext.SaveChangesAsync();

            return JSONResult.ResponseOk();
        }
    }
}
