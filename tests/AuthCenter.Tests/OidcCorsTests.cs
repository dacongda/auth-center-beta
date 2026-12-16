using AuthCenter.Controllers;
using AuthCenter.Handler;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.Utils;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Http.Headers;
using Xunit;

namespace AuthCenter.Tests;

public sealed class OidcCorsTests
{
    private const string Dash = "https://dash.example.test";
    private const string Other = "https://second.example.test:8443";
    private const string Discovery = "/.well-known/openid-configuration";
    private const string UserInfo = "/api/user/userinfo";

    [OrganizationDatabaseTests.PostgresFact]
    public Task Only_registered_origins_can_read_public_metadata_and_userinfo_is_client_bound() =>
        OrganizationDatabaseTests.InSchema(async db =>
    {
        db.Database.Migrate();
        var app = await db.Application.Include(a => a.Cert).SingleAsync();
        app.RedirectUrls = [Dash + "/login/generic_oauth"];
        db.Application.Add(new Application
        {
            Name = "other", ClientId = "other", ClientSecret = "fixture", CertId = app.CertId,
            RedirectUrls = [Other + "/*"], LoginFormSetting = new(), Scopes = ["openid"]
        });
        await db.SaveChangesAsync();

        const string issuer = "https://issuer.example.test";
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = AppContext.BaseDirectory });
        builder.Configuration["ServerStrings:FrontEndUrl"] = issuer;
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton(db).AddDistributedMemoryCache();
        builder.Services.AddSingleton<IVerificationCodeService>(new VerificationCodeService(null!));
        builder.Services.AddAuthentication().AddScheme<AuthenticationSchemeOptions, BearerAuthorizationHandler>(
            BearerAuthorizationHandler.BearerSchemeName, _ => { });
        builder.Services.AddCors();
        builder.Services.AddScoped<ICorsPolicyProvider, OidcCorsPolicyProvider>();
        builder.Services.AddControllers().AddApplicationPart(typeof(WellKnowController).Assembly);
        await using var server = builder.Build();
        server.UseRouting();
        server.UseCors();
        server.UseAuthentication();
        server.UseAuthorization();
        server.MapControllers();
        await server.StartAsync();
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri(server.Urls.Single()) };

        async Task<HttpResponseMessage> Request(string path, string origin, string? preflight = null, string? token = null)
        {
            using var req = new HttpRequestMessage(preflight == null ? HttpMethod.Get : HttpMethod.Options, path);
            req.Headers.Add("Origin", origin);
            if (preflight != null)
            {
                req.Headers.Add("Access-Control-Request-Method", "GET");
                req.Headers.Add("Access-Control-Request-Headers", preflight);
            }
            if (token != null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            return await http.SendAsync(req);
        }

        static void Allowed(HttpResponseMessage response, string origin)
        {
            Assert.True(response.IsSuccessStatusCode);
            Assert.Equal(origin, Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
            Assert.False(response.Headers.Contains("Access-Control-Allow-Credentials"));
        }

        using var preflight = await Request(Discovery, Dash, "x-grafana-device-id,content-type");
        Assert.Equal(HttpStatusCode.NoContent, preflight.StatusCode);
        Allowed(preflight, Dash);
        Assert.Contains("X-Grafana-Device-Id", string.Join(',', preflight.Headers.GetValues("Access-Control-Allow-Headers")));
        using var discovery = await Request(Discovery, Dash);
        Allowed(discovery, Dash);
        Assert.Contains("Origin", discovery.Headers.Vary);
        Assert.Contains(issuer + "/api/oauth/token", await discovery.Content.ReadAsStringAsync());
        using var jwks = await Request("/.well-known/jwks", Other);
        Allowed(jwks, Other);
        using var bad = await Request(Discovery, Dash + ".invalid");
        Assert.False(bad.Headers.Contains("Access-Control-Allow-Origin"));
        foreach (var path in new[] { "/api/user/list", "/api/auth/login", "/api/oauth/token", "/api/oauth/introspect" })
        {
            using var denied = await Request(path, Dash, "content-type");
            Assert.False(denied.Headers.Contains("Access-Control-Allow-Origin"));
        }

        var user = await db.User.SingleAsync();
        var token = TokenUtil.GenerateCodeToken("fixture", app.Cert!, user, app, issuer, "openid", null).AccessToken!;
        await server.Services.GetRequiredService<IDistributedCache>().SetStringAsync("Login:OAuth:Token:fixture", "1");
        using var options = await Request(UserInfo, Dash, "authorization");
        Allowed(options, Dash);
        using var own = await Request(UserInfo, Dash, token: token);
        Allowed(own, Dash);
        using var unrelated = await Request(UserInfo, Other, token: token);
        Assert.False(unrelated.Headers.Contains("Access-Control-Allow-Origin"));
        app.GroupRoleRules = [new() { GroupId = user.GroupId!.Value, Roles = ["restricted"] }];
        await db.SaveChangesAsync();
        using var restricted = await Request(UserInfo, Dash, token: token);
        Assert.Equal(HttpStatusCode.Unauthorized, restricted.StatusCode);
        app.RedirectUrls = [];
        await db.SaveChangesAsync();
        using var removed = await Request(Discovery, Dash);
        Assert.False(removed.Headers.Contains("Access-Control-Allow-Origin"));
        await server.StopAsync();
    });
}
