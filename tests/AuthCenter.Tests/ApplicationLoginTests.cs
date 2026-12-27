using AuthCenter.Controllers;
using AuthCenter.Models;
using AuthCenter.Services;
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
        GroupName = "built-in", Name = "admin", Password = "Fixture-only-42", LoginMethod = "Password", Type = type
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
        user.Password = BCrypt.Net.BCrypt.HashPassword("Fixture-only-42", 4);
        user.PasswordIsInitial = false;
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
        var user = await db.User.SingleAsync();
        user.Password = BCrypt.Net.BCrypt.HashPassword("Fixture-only-42", 4);
        user.PasswordIsInitial = false;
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

    [OrganizationDatabaseTests.PostgresFact]
    public Task Registration_and_admin_reset_use_the_destination_organization_at_write_time() =>
        OrganizationDatabaseTests.InSchema(async db =>
    {
        db.Database.Migrate();
        var app = await db.Application.SingleAsync();
        app.ProviderItems.Clear();
        var root = await db.PhysicalGroups.SingleAsync();
        root.DisableSignup = false;
        root.PasswordHashMethod = "pbkdf2-sha512";
        db.Group.AddRange(new Group { Id = 10, Name = "other", PasswordHashMethod = "pbkdf2-sha256" },
            new Group { Id = 11, Name = "team", ParentId = 10, TopId = 10 });
        await db.SaveChangesAsync();

        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var auth = new AuthController(null!, cache, db, null!, null!, null!, null!);
        var registration = new RegisterUser { GroupName = root.Name, Id = "member", Name = "Member", Password = "Fixture-initial-42" };
        Assert.Equal(0, (await auth.Register(registration)).code);
        var member = await db.User.AsNoTracking().SingleAsync(u => u.Id == registration.Id);
        Assert.Equal("pbkdf2-sha512", member.PasswordHashMethod);
        Assert.True(member.VerifyPassword(registration.Password));

        var admin = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "admin");
        var users = new UserController(null!, cache, db, null!, null!)
            { ControllerContext = OrganizationDatabaseTests.ConsoleFor(admin) };
        var reset = new UpdateUserRequest { Id = member.Id, Name = member.Name, GroupId = 11, NewPassword = "Fixture-reset-42" };
        Assert.Equal(0, (await users.Update(reset)).code);
        var moved = await db.User.AsNoTracking().SingleAsync(u => u.Id == member.Id);
        Assert.Equal("pbkdf2-sha256", moved.PasswordHashMethod);
        Assert.NotEqual(member.PasswordSalt, moved.PasswordSalt);
        Assert.True(moved.VerifyPassword(reset.NewPassword));
        Assert.False(moved.VerifyPassword(registration.Password));
    });

    [OrganizationDatabaseTests.PostgresFact]
    public Task Initial_password_change_uses_the_root_policy_and_requires_a_fresh_login() =>
        OrganizationDatabaseTests.InSchema(async db =>
    {
        db.Database.Migrate();
        const string initialPassword = "Fixture-initial-password-42";
        const string newPassword = "fixture-personal-password";
        var app = await db.Application.SingleAsync();
        app.ProviderItems.Clear();
        var root = await db.PhysicalGroups.SingleAsync();
        root.PasswordHashMethod = "pbkdf2-sha256";
        root.PasswordMinLength = 24;
        root.PasswordRequiredCharacters = ["lowercase"];
        var child = new Group { Id = 42, Name = "department", ParentId = root.Id, TopId = root.Id };
        var member = new User { Id = "member", Name = "Member", GroupId = child.Id, PasswordIsInitial = true,
            Password = BCrypt.Net.BCrypt.HashPassword(initialPassword, 4) };
        db.Group.Add(child);
        db.User.Add(member);
        await db.SaveChangesAsync();
        Assert.Equal(24, await PasswordPolicy.MinimumLengthAsync(db, child.Id));

        var config = new ConfigurationBuilder().Build();
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var (redis, fake) = ProtocolTests.FakeDatabase();
        AuthController Controller(string sessionKey)
        {
            var context = new DefaultHttpContext();
            context.Session = new DistributedSession(cache, sessionKey, TimeSpan.FromMinutes(10),
                TimeSpan.FromSeconds(10), () => true, NullLoggerFactory.Instance, true);
            return new(null!, cache, db, config, redis, null!, null!) { ControllerContext = new() { HttpContext = context } };
        }
        LoginUser Login(string password) => new()
        {
            GroupName = root.Name, Name = member.Id, Password = password, LoginMethod = "Password", Type = "login"
        };

        var auth = Controller("password-change-browser");
        var response = await auth.Login(Login(initialPassword));
        Assert.Equal(0, response.code);
        var challenge = JsonSerializer.SerializeToElement(response.data, JsonSerializerOptions.Web);
        Assert.True(challenge.GetProperty("requirePasswordChange").GetBoolean());
        Assert.Equal(24, challenge.GetProperty("passwordMinLength").GetInt32());
        Assert.Equal("lowercase", challenge.GetProperty("passwordRequiredCharacters")[0].GetString());
        Assert.False(challenge.TryGetProperty("accessToken", out _));
        Assert.False(await db.UserSessions.AnyAsync());
        var id = challenge.GetProperty("passwordChangeId").GetString()!;
        Assert.False(string.IsNullOrWhiteSpace(id));
        var key = $"Login:PasswordChange:{id}";
        fake.Set(key, Assert.IsType<string>(await cache.GetStringAsync(key)));
        ChangeInitialPasswordRequest Change(string password) => new() { PasswordChangeId = id, NewPassword = password };
        Assert.NotEqual(0, (await Controller("unrelated-browser").ChangeInitialPassword(Change(newPassword))).code);
        Assert.NotEqual(0, (await auth.ChangeInitialPassword(Change("Short-strong-pass-42"))).code);
        Assert.NotEqual(0, (await auth.ChangeInitialPassword(Change(initialPassword))).code);
        Assert.Empty(fake.Scripts); // Binding and password validation do not consume a usable challenge.

        var changed = await auth.ChangeInitialPassword(Change(newPassword));
        Assert.Equal(0, changed.code);
        Assert.False(await db.UserSessions.AnyAsync());
        Assert.NotEqual(0, (await auth.ChangeInitialPassword(Change(newPassword))).code);
        var updated = await db.User.AsNoTracking().SingleAsync(u => u.Id == member.Id);
        Assert.NotEqual(member.SecurityStamp, updated.SecurityStamp);
        Assert.False(updated.PasswordIsInitial);
        Assert.Equal(root.PasswordHashMethod, updated.PasswordHashMethod);
        Assert.NotNull(updated.PasswordSalt);
        Assert.True(updated.VerifyPassword(newPassword));
        Assert.False(updated.VerifyPassword(initialPassword));

        var fresh = await auth.Login(Login(newPassword));
        Assert.Equal(0, fresh.code);
        var result = JsonSerializer.SerializeToElement(fresh.data, JsonSerializerOptions.Web);
        Assert.False(string.IsNullOrWhiteSpace(result.GetProperty("accessToken").GetString()));
        Assert.False(result.TryGetProperty("passwordChangeId", out _));
        Assert.Equal(member.Id, (await db.UserSessions.SingleAsync()).UserId);
    });
}
