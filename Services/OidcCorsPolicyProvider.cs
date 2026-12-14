using AuthCenter.Data;
using AuthCenter.Handler;
using AuthCenter.Models;
using AuthCenter.Utils;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Net.Http.Headers;

namespace AuthCenter.Services;

/// <summary>Named policies only. No default policy, cookies, or cross-origin access to management endpoints.</summary>
public sealed class OidcCorsPolicyProvider(AuthCenterDbContext db) : ICorsPolicyProvider
{
    public const string Metadata = "OidcMetadata";
    public const string UserInfo = "OidcUserInfo";

    public async Task<CorsPolicy?> GetPolicyAsync(HttpContext context, string? policyName)
    {
        if (policyName is not (Metadata or UserInfo)) return null;
        var request = context.Request;
        var preflight = HttpMethods.IsOptions(request.Method);
        var method = preflight ? request.Headers.AccessControlRequestMethod.ToString() : request.Method;
        var origin = request.Headers.Origin.ToString();
        if (!HttpMethods.IsGet(method) || !RedirectUriPolicy.IsOrigin(origin)) return null;

        if (policyName == UserInfo && !preflight)
        {
            // A preflight has no bearer token. For the actual response, only the token's verified client counts.
            var auth = await context.AuthenticateAsync(BearerAuthorizationHandler.BearerSchemeName);
            if (!auth.Succeeded || context.Items["application"] is not Application client
                || !RedirectUriPolicy.IsOriginAllowed(origin, client.RedirectUrls)) return null;
        }
        else if (!await HasRegisteredOrigin(origin, context.RequestAborted)) return null;

        var policy = new CorsPolicyBuilder().WithMethods(HttpMethods.Get)
            .SetIsOriginAllowed(value => string.Equals(value, origin, StringComparison.Ordinal));
        if (policyName == Metadata)
            policy.WithHeaders(HeaderNames.Accept, HeaderNames.ContentType, "X-Grafana-Device-Id", "X-Grafana-Org-Id");
        else
            policy.WithHeaders(HeaderNames.Accept, HeaderNames.Authorization, HeaderNames.ContentType);
        return policy.Build();
    }

    private async Task<bool> HasRegisteredOrigin(string origin, CancellationToken ct)
    {
        // Select only callback lists; edits and removals take effect on the next request.
        var lists = db.Application.AsNoTracking().Where(app => app.RedirectUrls != null)
            .Select(app => app.RedirectUrls).AsAsyncEnumerable();
        await foreach (var urls in lists.WithCancellation(ct))
            if (RedirectUriPolicy.IsOriginAllowed(origin, urls)) return true;
        return false;
    }
}
