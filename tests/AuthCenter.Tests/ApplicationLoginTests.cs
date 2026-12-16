using AuthCenter.Controllers;
using AuthCenter.ViewModels.Request;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Session;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using System.Text.Json;
using Xunit;

namespace AuthCenter.Tests;

public sealed class ApplicationLoginTests
{
    private const string Callback = "https://client.example.test/login";

    private static LoginUser Password(string type) => new()
    {
        GroupName = "built-in", Name = "admin", Password = "fixture-only", LoginMethod = "Password", Type = type
    };

    [OrganizationDatabaseTests.PostgresFact]
    public Task All_login_types_check_roles_before_creating_a_session_and_again_after_an_MFA_challenge() =>
        OrganizationDatabaseTests.InSchema(async db =>
    {
        db.Database.Migrate();
        var app = await db.Application.SingleAsync();
        app.ProviderItems.Clear();
        app.GroupRoleRules = [new() { GroupId = app.GroupIds.Single(), Roles = ["staff"] }];
        var user = await db.User.SingleAsync();
        user.Password = BCrypt.Net.BCrypt.HashPassword("fixture-only", 4);
        await db.SaveChangesAsync();

        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var (redis, _) = ProtocolTests.FakeDatabase();
        var auth = new AuthController(null!, cache, db, null!, redis, null!, null!)
        {
            ControllerContext = new() { HttpContext = new DefaultHttpContext() }
        };
        auth.HttpContext.Session = new DistributedSession(cache, "fixture", TimeSpan.FromMinutes(10),
            TimeSpan.FromSeconds(10), () => true, NullLoggerFactory.Instance, true);
        auth.Request.QueryString = new QueryString($"?client_id={app.ClientId}");
        foreach (var type in new[] { "login", "oauth", "saml", "cas" })
        {
            var denied = await auth.Login(Password(type));
            Assert.NotEqual(0, denied.code);
            Assert.Contains("角色", denied.message);
        }
        Assert.False(await db.UserSessions.AnyAsync());

        var group = await db.Group.SingleAsync();
        group.DefaultRoles = ["staff"];
        user.EnableTotpMfa = true;
        user.TotpSecret = "fixture";
        await db.SaveChangesAsync();
        var challenge = await auth.Login(Password("login"));
        var verify = Password("login");
        verify.IsMfaVerify = true;
        verify.LoginMethod = "TOTP";
        verify.CaptchaId = JsonSerializer.SerializeToElement(challenge.data).GetProperty("MfaVerifyId").GetString()!;
        group.DefaultRoles = [];
        await db.SaveChangesAsync();
        Assert.Contains("角色", (await auth.Login(verify)).message);
        Assert.False(await db.UserSessions.AnyAsync());
    });

    [OrganizationDatabaseTests.PostgresFact]
    public Task Removing_an_inherited_role_invalidates_outstanding_codes_access_tokens_and_CAS_tickets() =>
        OrganizationDatabaseTests.InSchema(async db =>
    {
        db.Database.Migrate();
        var app = await db.Application.Include(a => a.Cert).SingleAsync();
        var group = await db.Group.SingleAsync();
        group.DefaultRoles = ["staff"];
        app.ProviderItems.Clear();
        app.RedirectUrls = [Callback];
        app.GroupRoleRules = [new() { GroupId = group.Id, Roles = ["staff"] }];
        (await db.User.SingleAsync()).Password = BCrypt.Net.BCrypt.HashPassword("fixture-only", 4);
        await db.SaveChangesAsync();

        var config = new ConfigurationBuilder().Build();
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var (redis, fake) = ProtocolTests.FakeDatabase();
        var http = new DefaultHttpContext();
        http.Request.Scheme = "https";
        http.Request.Host = new HostString("issuer.example.test");
        var auth = new AuthController(null!, cache, db, config, redis, null!, null!) { ControllerContext = new() { HttpContext = http } };
        http.Request.QueryString = new($"?client_id={app.ClientId}&redirect_uri={Callback}&response_type=code%20token&scope=openid");
        var issued = Assert.IsType<Dictionary<string, string>>((await auth.Login(Password("oauth"))).data);
        http.Request.QueryString = new($"?client_id={app.ClientId}&service={Callback}");
        var ticket = JsonSerializer.SerializeToElement((await auth.Login(Password("cas"))).data).GetProperty("st").GetString();
        var ticketKey = $"Login:CAS:ST:{ticket}";
        var ticketData = Assert.IsType<string>(await cache.GetStringAsync(ticketKey));

        http.Items["application"] = app;
        http.Request.ContentType = "application/x-www-form-urlencoded";
        var oauth = new OAuthController(cache, db, config, redis) { ControllerContext = auth.ControllerContext };
        async Task<bool> Active() => JsonSerializer.SerializeToElement(
            Assert.IsType<JsonResult>(await oauth.Introspection(issued["token"], null)).Value).GetProperty("active").GetBoolean();
        Assert.True(await Active());
        group.DefaultRoles = [];
        await db.SaveChangesAsync();
        Assert.False(await Active());
        var result = Assert.IsType<JsonResult>(await oauth.Token(issued["code"], "authorization_code", Callback, null, null, null));
        Assert.Equal("invalid_grant", JsonSerializer.SerializeToElement(result.Value).GetProperty("error").GetString());
        Assert.Empty(fake.Scripts); // Denial precedes code consumption and issuance.
        var cas = new CasController(db, cache, config, redis) { ControllerContext = auth.ControllerContext };
        http.Request.QueryString = new($"?service={Callback}&ticket={ticket}");
        fake.Set(ticketKey, ticketData);
        Assert.Equal("no\n", await cas.CasValidate(group.Name, app.ClientId!));
        // Control: identical bindings and subject pass with the role restored and a fresh cache entry.
        group.DefaultRoles = ["staff"];
        await db.SaveChangesAsync();
        fake.Set(ticketKey, ticketData);
        Assert.Equal("yes\nadmin\n", await cas.CasValidate(group.Name, app.ClientId!));
    });
}
