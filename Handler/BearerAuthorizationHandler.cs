using AuthCenter.Data;
using AuthCenter.Services;
using AuthCenter.Utils;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Options;
using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Encodings.Web;

namespace AuthCenter.Handler
{
    public class BearerAuthorizationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
    {
        public const string BearerSchemeName = "BearerSchemeAuthorization";
        private readonly AuthCenterDbContext _authCenterDbContext;
        private readonly IDistributedCache _cache;
        private readonly IConfiguration _configuration;
        private string _failReason = "invalid_token";
        private string _failReasonDescription = "Token is invalid or expired";

        public BearerAuthorizationHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger,
            UrlEncoder encoder, AuthCenterDbContext authCenterDbContext, IDistributedCache cache, IConfiguration configuration)
            : base(options, logger, encoder)
        {
            _authCenterDbContext = authCenterDbContext;
            _cache = cache;
            _configuration = configuration;
        }

        protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!AuthenticationHeaderValue.TryParse(Request.Headers.Authorization.ToString(), out var header)
                || !"Bearer".Equals(header.Scheme, StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(header.Parameter))
                return Fail("invalid_request", "Expected a Bearer token");

            try
            {
                // Untrusted claims are used only to locate a candidate verification key.
                var untrusted = new JwtSecurityToken(header.Parameter);
                var clientId = untrusted.Audiences.SingleOrDefault();
                if (string.IsNullOrEmpty(clientId)) return Fail();
                var app = await _authCenterDbContext.Application.AsNoTracking().Include(a => a.Cert)
                    .FirstOrDefaultAsync(a => a.ClientId == clientId);
                if (app is null) return Fail();
                var validated = TokenUtil.ValidateToken(header.Parameter, app, ControllerUtils.GetFrontUrl(_configuration, Request));
                if (validated.FindFirst("token_type")?.Value != "access_token") return Fail();
                var subject = validated.FindFirst("sub")?.Value;
                var stamp = validated.FindFirst("security_stamp")?.Value;
                var tokenId = TokenUtil.GetTokenId(validated.FindFirst("jti")?.Value ?? "", "access_token");
                if (string.IsNullOrEmpty(subject) || string.IsNullOrEmpty(stamp) || string.IsNullOrEmpty(tokenId)
                    || await _cache.GetStringAsync($"Login:OAuth:Token:{tokenId}") is null)
                    return Fail();

                var user = await _authCenterDbContext.User.AsNoTracking().Include(u => u.Group)
                    .FirstOrDefaultAsync(u => u.Id == subject);
                if (!AccountSecurity.IsCurrent(user, stamp)) return Fail();
                var inheritedRoles = new List<string>();
                if (user!.Group is not null)
                {
                    var chain = user.Group.ParentChain;
                    var groupRoles = await _authCenterDbContext.Group.AsNoTracking()
                        .Where(g => g.Id == user.GroupId || g.ParentChain != "" && (g.ParentChain == chain || chain.StartsWith(g.ParentChain + "/")))
                        .Select(g => g.DefaultRoles).ToListAsync();
                    inheritedRoles.AddRange(groupRoles.SelectMany(roles => roles));
                }
                // Append is non-mutating: construct and assign the effective roles, including the platform role.
                user!.Roles = AccountSecurity.EffectiveRoles(user, inheritedRoles);
                user.LoginApplication = app.Id;
                var claims = user.Roles.Select(role => new Claim(ClaimTypes.Role, role)).ToList();
                claims.Add(new(ClaimTypes.NameIdentifier, user.Id));
                claims.Add(new(ClaimTypes.Name, user.Id));
                claims.Add(new(ClaimTypes.GivenName, user.Name));
                var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, BearerSchemeName));
                Context.Items["user"] = user;
                Context.Items["application"] = app;
                Context.Items["scope"] = validated.FindFirst("scope");
                Context.Items["tokenId"] = tokenId;
                return AuthenticateResult.Success(new(principal, BearerSchemeName));
            }
            catch (Exception exception)
            {
                Logger.LogDebug(exception, "Bearer authentication rejected");
                // Neither parser errors nor DB/key details are suitable for an authentication response header.
                return Fail();
            }
        }

        private AuthenticateResult Fail(string reason = "invalid_token", string description = "Token is invalid or expired")
        {
            _failReason = reason;
            _failReasonDescription = description;
            return AuthenticateResult.Fail(description);
        }

        protected override Task HandleChallengeAsync(AuthenticationProperties properties)
        {
            Response.Headers["WWW-Authenticate"] = $"Bearer error=\"{_failReason}\", error_description=\"{_failReasonDescription}\"";
            return base.HandleChallengeAsync(properties);
        }

        protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
        {
            Response.Headers["WWW-Authenticate"] = "Bearer error=\"insufficient_scope\", error_description=\"insufficient_scope\"";
            return base.HandleForbiddenAsync(properties);
        }
    }
}
