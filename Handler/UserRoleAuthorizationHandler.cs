using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels.Request;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Options;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace AuthCenter.Handler
{
    public class UserRoleAuthorizationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
    {
        public const string UserRoleSchemeName = "UserRoleAuthorization";
        private readonly IDistributedCache _cache;
        private readonly AuthCenterDbContext _authCenterDbContext;

        public UserRoleAuthorizationHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder, IDistributedCache cache, AuthCenterDbContext authCenterDbContext) : base(options, logger, encoder)
        {
            _cache = cache;
            _authCenterDbContext = authCenterDbContext;
        }

        protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var token = Request.Headers.Authorization.ToString();
            if (string.IsNullOrWhiteSpace(token)) return AuthenticateResult.Fail("token不能为空");
            if (token.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase)) return AuthenticateResult.NoResult();
            var cachedJson = await _cache.GetStringAsync($"Login:Auth:{token}");
            if (string.IsNullOrWhiteSpace(cachedJson)) return AuthenticateResult.Fail("token无效");

            CachedUser? cached;
            try { cached = JsonSerializer.Deserialize<CachedUser>(cachedJson); }
            catch (JsonException) { return AuthenticateResult.Fail("token无效"); }
            // No fallback to a username-only legacy cache: it has no account-generation binding.
            if (cached is null || string.IsNullOrWhiteSpace(cached.Id) || string.IsNullOrWhiteSpace(cached.SecurityStamp))
                return AuthenticateResult.Fail("token无效，请重新登录");
            var current = await (from u in _authCenterDbContext.User.AsNoTracking().Include(u => u.Group)
                                 from app in _authCenterDbContext.Application.AsNoTracking()
                                 where u.Id == cached.Id && app.Id == cached.LoginApplication
                                 select new
                                 {
                                     User = u,
                                     App = new Application { GroupIds = app.GroupIds, GroupRoleRules = app.GroupRoleRules,
                                         VirtualGroupIds = app.VirtualGroupIds }
                                 }).FirstOrDefaultAsync();
            if (current is null || !AccountSecurity.IsCurrent(current.User, cached.SecurityStamp)
                || !await ApplicationRolePolicy.MatchesRulesAsync(_authCenterDbContext, current.App, current.User))
                return AuthenticateResult.Fail("用户已禁用或登录已失效，请重新登录");

            var dbUser = current.User;
            dbUser.LoginApplication = cached.LoginApplication;
            var identity = new ClaimsIdentity(new[]
            {
                new Claim(ClaimTypes.NameIdentifier, dbUser.Id),
                new Claim(ClaimTypes.Name, dbUser.Id),
                new Claim(ClaimTypes.GivenName, dbUser.Name),
            }, UserRoleSchemeName);
            foreach (var role in ManagementScope.For(dbUser).ConsoleRoles)
                identity.AddClaim(new Claim(ClaimTypes.Role, role));
            Context.Items["user"] = dbUser;
            return AuthenticateResult.Success(new(new ClaimsPrincipal(identity), UserRoleSchemeName));
        }
    }
}
