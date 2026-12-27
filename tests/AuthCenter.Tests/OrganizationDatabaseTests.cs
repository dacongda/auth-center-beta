using AuthCenter.Controllers;
using AuthCenter.Data;
using AuthCenter.Handler;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using NPOI.XSSF.UserModel;
using System.Security.Claims;
using System.Text.Json;
using Xunit;

namespace AuthCenter.Tests;

// Opt-in: set AUTHCENTER_TEST_POSTGRES to a dedicated test database, never the server's connection string.
public sealed class OrganizationDatabaseTests
{
    internal sealed class PostgresFactAttribute : FactAttribute
    {
        public PostgresFactAttribute()
        {
            if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("AUTHCENTER_TEST_POSTGRES")))
                Skip = "Requires AUTHCENTER_TEST_POSTGRES";
        }
    }

    internal static async Task InSchema(Func<AuthCenterDbContext, Task> test)
    {
        var settings = new NpgsqlConnectionStringBuilder(Environment.GetEnvironmentVariable("AUTHCENTER_TEST_POSTGRES"));
        Assert.EndsWith("_test", settings.Database);
        var schema = "org_test_" + Guid.NewGuid().ToString("N");
        settings.SearchPath = schema;
        settings.Pooling = false;
        await using var connection = new NpgsqlConnection(settings.ConnectionString);
        await connection.OpenAsync();
        await new NpgsqlCommand($"CREATE SCHEMA {schema}", connection).ExecuteNonQueryAsync();
        try
        {
            await using var db = new AuthCenterDbContext(new DbContextOptionsBuilder<AuthCenterDbContext>()
                .UseNpgsql(connection).UseSnakeCaseNamingConvention().Options);
            await test(db);
        }
        finally
        {
            await new NpgsqlCommand($"DROP SCHEMA {schema} CASCADE", connection).ExecuteNonQueryAsync();
        }
    }

    private static Group Group(int id, string name, int parent = 0) => new()
    {
        Id = id, Name = name, DisplayName = name, ParentId = parent, TopId = 99, ParentChain = "stale",
        DefaultRoles = [name, "common", "ADMIN", "platform-admin"]
    };

    private static User Account(string id, int? group, bool admin = false) => new()
        { Id = id, Name = id, GroupId = group, IsAdmin = admin, Roles = ["personal", "common"] };

    private static Application App(int id, params int[] groups) => new()
    {
        Id = id, Name = $"app{id}", ClientId = $"client{id}", ClientSecret = $"secret{id}", CertId = 1,
        GroupIds = groups, Scopes = ["openid"], LoginFormSetting = new(), LoginMethods = [new("password", "")],
        ProviderItems = [new ProviderItem { ProviderId = 1, Type = "Captcha", Rule = ["Number"] }]
    };

    internal static ControllerContext ConsoleFor(User current)
    {
        var identity = new ClaimsIdentity("test");
        identity.AddClaim(new Claim(ClaimTypes.Name, current.Id));
        foreach (var role in ManagementScope.For(current).ConsoleRoles) identity.AddClaim(new Claim(ClaimTypes.Role, role));
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(identity) };
        context.Items["user"] = current;
        return new ControllerContext { HttpContext = context };
    }

    private static int Total(JSONResult result) => JsonSerializer.SerializeToElement(result.data).GetProperty("total").GetInt32();

    [PostgresFact]
    public Task Organization_audit_is_read_only_scoped_before_pagination_and_excludes_credentials() => InSchema(async db =>
    {
        db.Database.Migrate();
        db.Group.AddRange(Group(11, "A"), Group(12, "B"), Group(21, "dept", 11), Group(31, "team", 21));
        db.User.AddRange(Account("manager", 11, true), Account("member", 31), Account("outside", 12), Account("unassigned", null));
        static UserSession Login(string id, int order, string type = "login") => new()
        {
            UserId = id, SessionId = $"session-{order}", LoginToken = $"token-{order}", LoginType = type,
            LoginApplication = "shared-app", LoginMethod = "Password", ExpiredAt = DateTime.UtcNow.AddHours(order)
        };
        db.UserSessions.AddRange(Login("manager", 1), Login("member", 2), Login("outside", 3), Login("unassigned", 4),
            Login("admin", 5), Login("member", 6, "oauth"), Login("deleted", 7));
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var accounts = await db.User.AsNoTracking().Include(u => u.Group).ToDictionaryAsync(u => u.Id);
        var audit = new AuditLoggingController(db) { ControllerContext = ConsoleFor(accounts["manager"]) };
        foreach (var (page, expected) in new[] { (1, "member"), (2, "manager") })
        {
            var result = await audit.GetUserSessionList(page, 1);
            Assert.Equal(2, Total(result));
            var item = Assert.Single(JsonSerializer.SerializeToElement(result.data, JsonSerializerOptions.Web)
                .GetProperty("items").EnumerateArray());
            Assert.Equal(expected, item.GetProperty("userId").GetString());
            Assert.Equal("shared-app", item.GetProperty("loginApplication").GetString());
            Assert.False(string.IsNullOrEmpty(item.GetProperty("id").GetString()));
            Assert.False(item.TryGetProperty("sessionId", out _));
            Assert.False(item.TryGetProperty("loginToken", out _));
            Assert.DoesNotContain("session-", item.GetRawText());
            Assert.DoesNotContain("token-", item.GetRawText());
        }

        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var auth = new AuthController(null!, cache, db, null!, null!, null!, null!) { ControllerContext = audit.ControllerContext };
        var revoke = JsonSerializer.SerializeToElement(new { sessionId = "session-2" });
        Assert.NotEqual(0, (await auth.RevokeSession(revoke)).code);
        audit.ControllerContext = ConsoleFor(accounts["member"]);
        Assert.NotEqual(0, (await audit.GetUserSessionList(1, 10)).code);
        audit.ControllerContext = ConsoleFor(accounts["admin"]);
        var global = await audit.GetUserSessionList(1, 10);
        Assert.Equal(6, Total(global));
        Assert.Contains("session-2", JsonSerializer.Serialize(global.data));
        auth.ControllerContext = audit.ControllerContext;
        Assert.Equal(0, (await auth.RevokeSession(revoke)).code);
    });

    [PostgresFact]
    public Task Upgrade_and_reparent_repair_descendants_and_dynamic_roles() => InSchema(async db =>
    {
        // The live seeder reads today's Application columns. Build the historical schema without it.
        var legacy = db.GetService<IMigrator>().GenerateScript(toMigration: "20261213000100_UserSshKeyName");
        await using var command = db.Database.GetDbConnection().CreateCommand();
        command.CommandText = legacy;
        await command.ExecuteNonQueryAsync();
        // This schema predates the group discriminator and virtual chain columns.
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO "group" (id, name, display_name, parent_id, top_id, parent_chain, default_roles, disable_signup)
            SELECT id, name, name, parent, 99, 'stale', ARRAY[name, 'common', 'ADMIN', 'platform-admin'], false
            FROM (VALUES (11,'A',0), (12,'B',0), (21,'dept',11), (31,'team',21),
                         (41,'leaf',31), (51,'orphan',77), (61,'cycle1',62), (62,'cycle2',61)) AS old(id,name,parent)
            """);
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO "user" (id, name, group_id, roles, is_admin, email_verified, phone_verified, preferred_mfa_type,
                totp_secret, enable_email_mfa, enable_phone_mfa, enable_totp_mfa, recovery_code)
            VALUES ('member', 'member', 41, ARRAY['personal','common'], false, false, false, '', '', false, false, false, '')
            """);
        var legacyHash = BCrypt.Net.BCrypt.HashPassword("Legacy-password-42", 4);
        await db.Database.ExecuteSqlAsync($"UPDATE \"user\" SET password = {legacyHash} WHERE id = 'member'");
        db.UserSessions.Add(new UserSession { SessionId = "old", UserId = "member" });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        db.Database.Migrate();
        var member = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "member");
        Assert.Equal("bcrypt", member.PasswordHashMethod);
        Assert.Null(member.PasswordSalt);
        Assert.Equal(legacyHash, member.Password);
        Assert.True(member.VerifyPassword("Legacy-password-42"));
        Assert.Equal("bcrypt", member.Group!.PasswordHashMethod);
        Assert.Equal(11, member.Group.TopId);
        Assert.Equal("A/dept/team/leaf", member.Group.ParentChain);
        Assert.All(await db.Group.Where(g => g.Id >= 51).ToListAsync(), g => Assert.Null(g.TopId));
        Assert.Equal(new[] { "personal", "common", "A", "dept", "team", "leaf", "user" },
            await AccountSecurity.EffectiveRolesAsync(db, member));

        var groups = new GroupController(db)
            { ControllerContext = ConsoleFor(await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "admin")) };
        Assert.Equal(0, groups.Put(Group(21, "engineering", 12)).code);
        Assert.Empty(await db.UserSessions.Where(s => s.UserId == "member").ToListAsync());
        Assert.NotEqual(member.SecurityStamp, (await db.User.AsNoTracking().SingleAsync(u => u.Id == "member")).SecurityStamp);
        Assert.NotEqual(0, groups.Put(Group(21, "cycle", 41)).code);
        Assert.Equal(0, groups.Post(Group(0, "last", 41)).code);
        var child = await db.Group.AsNoTracking().SingleAsync(g => g.Name == "last");
        Assert.Equal(12, child.TopId);
        Assert.Equal("B/engineering/team/leaf/last", child.ParentChain);
        var changedRoles = await AccountSecurity.EffectiveRolesAsync(db, member);
        Assert.Contains("B", changedRoles);
        Assert.DoesNotContain("A", changedRoles);
    });

    [PostgresFact]
    public Task Rollback_preserves_credentials_that_still_depend_on_the_salt_column() => InSchema(async db =>
    {
        db.Database.Migrate();
        var user = AccountSecurity.Create(new() { Id = "member", Name = "Member", Password = "Fixture-pass-42" },
            PasswordPolicy.DefaultSettings() with { HashMethod = "pbkdf2-sha256" });
        db.User.Add(user);
        await db.SaveChangesAsync();

        await using var command = db.Database.GetDbConnection().CreateCommand();
        command.CommandText = db.GetService<IMigrator>().GenerateScript("20261227000000_PasswordHashMethods",
            "20261226000000_DefaultLoginUserChoice", MigrationsSqlGenerationOptions.NoTransactions);
        var error = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync());
        Assert.Contains("Reset non-bcrypt passwords", error.MessageText);
        var stored = await db.User.AsNoTracking().SingleAsync(u => u.Id == user.Id);
        Assert.True(stored.VerifyPassword("Fixture-pass-42"));
    });

    [PostgresFact]
    public Task Personnel_scope_covers_counts_details_writes_moves_and_atomic_import() => InSchema(async db =>
    {
        db.Database.Migrate();
        db.Group.AddRange(Group(11, "A"), Group(12, "B"), Group(21, "dept", 11), Group(31, "team", 21));
        db.User.AddRange(Account("manager", 11, true), Account("member", 31), Account("outside", 12), Account("unassigned", null));
        db.UserThirdpartInfos.Add(new UserThirdpartInfo { UserId = "outside", ProviderName = "test" });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var manager = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "manager");
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var users = new UserController(null!, cache, db, null!, null!) { ControllerContext = ConsoleFor(manager) };
        var groups = new GroupController(db) { ControllerContext = ConsoleFor(manager) };
        var tree = Assert.IsType<List<Group>>(groups.GetGroupTree(null).data);
        Assert.Equal(11, Assert.Single(tree).Id);
        Assert.Equal(31, Assert.Single(Assert.Single(tree[0].Children!).Children!).Id);
        Assert.Empty(Assert.IsType<List<Group>>(groups.GetGroupTree(12, "flat").data));
        Assert.Equal(2, Total(users.List(1, 1, null, null, null)));
        Assert.Equal(0, Total(users.List(1, 20, "built-in", null, null)));
        Assert.Equal(0, (await users.Get("member")).code);
        Assert.NotEqual(0, (await users.UnBindThirdPart(new() { UserId = "outside", ProviderName = "test" })).code);
        Assert.True(await db.UserThirdpartInfos.AnyAsync(i => i.UserId == "outside"));
        foreach (var id in new[] { "admin", "outside", "unassigned" })
        {
            Assert.NotEqual(0, (await users.Get(id)).code);
            Assert.NotEqual(0, (await users.Update(new() { Id = id, Name = "changed", GroupId = 11 })).code);
            Assert.NotEqual(0, (await users.Delete(id)).code);
        }
        foreach (var id in new int?[] { 1, 12, null, 0, 999 })
        {
            Assert.NotEqual(0, (await users.Update(new() { Id = "member", Name = "changed", GroupId = id })).code);
            Assert.NotEqual(0, (await users.Add(new() { Id = "new", Name = "new", Password = "Temporary-test-42", GroupId = id })).code);
        }
        Assert.Equal(0, (await users.Update(new() { Id = "member", Name = "updated", GroupId = 21 })).code);
        users.Request.Form = ImportForm("member", "outside");
        Assert.NotEqual(0, (await users.ImportUser(11)).code);
        Assert.Equal("updated", (await db.User.AsNoTracking().SingleAsync(u => u.Id == "member")).Name);
        Assert.Equal(12, (await db.User.AsNoTracking().SingleAsync(u => u.Id == "outside")).GroupId);
        users.Request.Form = ImportForm("member");
        Assert.Equal(0, (await users.ImportUser(11)).code);
        Assert.Equal(11, (await db.User.AsNoTracking().SingleAsync(u => u.Id == "member")).GroupId);
        Assert.Equal(0, (await users.Delete("member")).code);
        users.ControllerContext = ConsoleFor(await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "admin"));
        Assert.Equal(0, (await users.Get("outside")).code);
        Assert.Equal(0, (await users.Get("unassigned")).code);
    });

    [PostgresFact]
    public Task Organization_administrators_manage_only_subgroups_inside_their_organization() => InSchema(async db =>
    {
        db.Database.Migrate();
        db.Group.AddRange(Group(11, "A"), Group(12, "B"), Group(21, "dept", 11), Group(22, "dept-b", 12));
        db.User.AddRange(Account("manager", 11, true), Account("child", 21, true), Account("other-manager", 12, true));
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var manager = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "manager");
        var groups = new GroupController(db) { ControllerContext = ConsoleFor(manager) };

        Assert.Equal(0, groups.Get(11).code);
        Assert.Equal(0, groups.Get(21).code);
        Assert.NotEqual(0, groups.Get(12).code);
        Assert.NotEqual(0, groups.Get(22).code);
        Assert.NotEqual(0, groups.Put(Group(11, "A", 0)).code);
        Assert.NotEqual(0, groups.Delete(11).code);

        Assert.Equal(0, groups.Post(new Group { Name = "team", DisplayName = "team", ParentId = 11 }).code);
        var team = await db.Group.AsNoTracking().SingleAsync(g => g.Name == "team");
        Assert.Equal(11, team.TopId);
        Assert.Equal("A/team", team.ParentChain);
        Assert.Equal(0, groups.Post(new Group { Name = "leaf", DisplayName = "leaf", ParentId = team.Id }).code);
        Assert.NotEqual(0, groups.Post(new Group { Name = "rogue", DisplayName = "rogue", ParentId = 0 }).code);
        Assert.NotEqual(0, groups.Post(new Group { Name = "rogue-b", DisplayName = "rogue-b", ParentId = 12 }).code);

        Assert.Equal(0, groups.Put(Group(21, "engineering", team.Id)).code);
        Assert.NotEqual(0, groups.Put(Group(21, "engineering", 12)).code);
        Assert.NotEqual(0, groups.Put(Group(21, "engineering", 0)).code);
        Assert.NotEqual(0, groups.Put(Group(22, "dept-b", 11)).code);
        Assert.NotEqual(0, groups.Delete(22).code);
        var leaf = await db.Group.AsNoTracking().SingleAsync(g => g.Name == "leaf");
        Assert.Equal(0, groups.Delete(leaf.Id).code);
        Assert.NotEqual(0, groups.Delete(12).code);

        var platform = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "admin");
        var allGroups = new GroupController(db) { ControllerContext = ConsoleFor(platform) };
        Assert.Equal(0, allGroups.Put(Group(11, "A", 0)).code);
        Assert.Equal(0, allGroups.Delete(22).code);
    });

    [PostgresFact]
    public Task Login_handler_derives_current_authority_and_rejects_old_session_after_move() => InSchema(async db =>
    {
        db.Database.Migrate();
        var department = Group(21, "dept", 11);
        department.TopId = 11;
        db.Group.AddRange(Group(11, "A"), Group(12, "B"), department);
        (await db.Application.SingleAsync()).GroupIds = [1, 11, 12];
        db.User.AddRange(Account("manager", 11, true), Account("child", 21, true));
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var services = new ServiceCollection();
        services.AddLogging().AddDistributedMemoryCache().AddSingleton(db);
        services.AddAuthentication(UserRoleAuthorizationHandler.UserRoleSchemeName)
            .AddScheme<AuthenticationSchemeOptions, UserRoleAuthorizationHandler>(UserRoleAuthorizationHandler.UserRoleSchemeName, _ => { });
        await using var provider = services.BuildServiceProvider();
        var cache = provider.GetRequiredService<IDistributedCache>();
        foreach (var user in await db.User.AsNoTracking().ToListAsync())
            await cache.SetStringAsync($"Login:Auth:{user.Id}", JsonSerializer.Serialize(new CachedUser
                { Id = user.Id, SecurityStamp = user.SecurityStamp, LoginApplication = 1 }));

        async Task<AuthenticateResult> Authenticate(string id)
        {
            using var scope = provider.CreateScope();
            var context = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
            context.Request.Headers.Authorization = id;
            return await context.AuthenticateAsync();
        }

        var manager = (await Authenticate("manager")).Principal!;
        Assert.True(manager.IsInRole("admin"));
        Assert.False(manager.IsInRole(ManagementScope.PlatformRole));
        Assert.True((await Authenticate("admin")).Principal!.IsInRole(ManagementScope.PlatformRole));
        Assert.True((await Authenticate("child")).Principal!.IsInRole("user"));
        var platform = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "admin");
        Assert.Equal(0, new GroupController(db) { ControllerContext = ConsoleFor(platform) }.Put(Group(11, "A", 12)).code);
        Assert.False((await Authenticate("manager")).Succeeded);
        Assert.False((await Authenticate("child")).Succeeded);
        Assert.True((await Authenticate("admin")).Succeeded);

        // Changing the application policy does not rotate the user's stamp. Check it on each request.
        var app = await db.Application.SingleAsync();
        app.GroupRoleRules = [new() { GroupId = 1, Roles = ["user"] }];
        await db.SaveChangesAsync();
        Assert.False((await Authenticate("admin")).Succeeded);
        app.GroupRoleRules[0].Roles = ["admin"];
        await db.SaveChangesAsync();
        Assert.True((await Authenticate("admin")).Succeeded);
    });

    private static IFormCollection ImportForm(params string[] ids)
    {
        using var book = new XSSFWorkbook();
        var sheet = book.CreateSheet();
        var header = sheet.CreateRow(0);
        header.CreateCell(0).SetCellValue("Id");
        header.CreateCell(1).SetCellValue("Name");
        foreach (var id in ids)
        {
            var row = sheet.CreateRow(sheet.LastRowNum + 1);
            row.CreateCell(0).SetCellValue(id);
            row.CreateCell(1).SetCellValue("imported");
        }
        using var stream = new MemoryStream();
        book.Write(stream, true);
        var data = new MemoryStream(stream.ToArray());
        return new FormCollection([], new FormFileCollection { new FormFile(data, 0, data.Length, "file", "users.xlsx") });
    }

    [PostgresFact]
    public Task Role_choices_include_only_visible_direct_members_and_do_not_disclose_accounts() => InSchema(async db =>
    {
        db.Database.Migrate();
        db.Group.AddRange(Group(11, "A"), Group(12, "B"), Group(21, "ops", 11));
        var manager = Account("manager", 11, true);
        manager.Roles = [" shared ", "admin", "root-only"];
        var member = Account("member", 21);
        member.Roles = ["shared", "ops-only", "ops-only", "User", "platform-admin"];
        var outside = Account("outside", 12);
        outside.Roles = ["foreign"];
        var disabled = Account("disabled", 21);
        disabled.IsForbidden = true;
        db.User.AddRange(manager, member, outside, disabled);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var accounts = await db.User.AsNoTracking().Include(u => u.Group).ToDictionaryAsync(u => u.Id);
        async Task<JsonElement> OptionsFor(string caller)
        {
            var apps = new ApplicationController(db) { ControllerContext = ConsoleFor(accounts[caller]) };
            return JsonSerializer.SerializeToElement((await apps.Options()).data, JsonSerializerOptions.Web)
                .GetProperty("groupMemberRoles");
        }
        var options = await OptionsFor("manager");
        Assert.Equal(new[] { "root-only", "shared" }, options.GetProperty("11").Deserialize<string[]>());
        Assert.Equal(new[] { "ops-only", "shared" }, options.GetProperty("21").Deserialize<string[]>());
        Assert.False(options.TryGetProperty("12", out _));
        Assert.Equal(new[] { "foreign" }, (await OptionsFor("admin")).GetProperty("12").Deserialize<string[]>());
    });

    [PostgresFact]
    public Task Application_role_rules_round_trip_and_only_explicit_updates_remove_restrictions() => InSchema(async db =>
    {
        db.Database.Migrate();
        db.Group.AddRange(Group(11, "A"), Group(12, "B"));
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var admin = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync();
        var apps = new ApplicationController(db) { ControllerContext = ConsoleFor(admin) };
        var client = App(0, 11, 12);
        client.GroupRoleRules = [new() { GroupId = 11, Roles = [" audit ", "audit"] }, new() { GroupId = 12, Roles = ["sales"] }];
        Assert.Equal(0, (await apps.Add(client)).code);
        var id = client.Id;
        async Task<Application> Reload()
        {
            db.ChangeTracker.Clear();
            var json = JsonSerializer.Serialize((await apps.Get(id)).data, JsonSerializerOptions.Web);
            return JsonSerializer.Deserialize<Application>(json, JsonSerializerOptions.Web)!;
        }

        var stored = await Reload();
        Assert.Equal(new[] { "audit", "sales" }, stored.GroupRoleRules!.SelectMany(rule => rule.Roles));
        stored.GroupIds = [11];
        Assert.NotEqual(0, (await apps.Update(stored)).code); // explicit rule for unassigned group 12
        stored.GroupRoleRules = null; // old client: retain rules only for the remaining groups
        Assert.Equal(0, (await apps.Update(stored)).code);
        stored = await Reload();
        Assert.Equal(new[] { 11 }, stored.GroupIds);
        Assert.Equal("password", Assert.Single(stored.LoginMethods).Name);
        Assert.Equal("Captcha", Assert.Single(stored.ProviderItems).Type);
        Assert.Equal(11, Assert.Single(stored.GroupRoleRules!).GroupId);
        stored.GroupRoleRules = [new() { GroupId = 11, Roles = ["changed"] }];
        Assert.Equal(0, (await apps.Update(stored)).code);
        stored = await Reload();
        Assert.Equal("changed", Assert.Single(Assert.Single(stored.GroupRoleRules!).Roles));
        stored.GroupRoleRules![0].Roles = [];
        Assert.Equal(0, (await apps.Update(stored)).code);
        stored = await Reload();
        Assert.Empty(Assert.Single(stored.GroupRoleRules!).Roles);
        stored.GroupRoleRules = [];
        Assert.Equal(0, (await apps.Update(stored)).code);
        Assert.Empty((await Reload()).GroupRoleRules!);
    });

    [PostgresFact]
    public Task Client_scope_protects_secrets_existing_and_proposed_assignments() => InSchema(async db =>
    {
        db.Database.Migrate();
        db.Application.AddRange(App(101, 11, 21), App(102, 12), App(103, 11, 12), App(104), App(105, 11), App(106, 21));
        var other = Group(12, "B");
        other.DefaultApplicationId = 105;
        db.Provider.Add(new Provider { Id = 999, Name = "external", Type = "Email", SubType = "SMTP", ClientSecret = "server-only" });
        db.Group.AddRange(Group(11, "A"), other, Group(21, "dept", 11));
        db.User.Add(Account("manager", 11, true));
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var manager = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "manager");
        var apps = new ApplicationController(db) { ControllerContext = ConsoleFor(manager) };
        Assert.Equal(2, Total(await apps.List(1, 1)));
        Assert.Empty(JsonSerializer.SerializeToElement((await apps.GetByGroup(12)).data).EnumerateArray());
        var options = JsonSerializer.Serialize((await apps.Options()).data);
        Assert.Contains("captcha_default", options);
        Assert.DoesNotContain("external", options);
        Assert.DoesNotContain("server-only", options);
        Assert.Equal(0, (await apps.Get(101)).code);
        foreach (var id in new[] { 1, 102, 103, 104, 105 })
        {
            Assert.NotEqual(0, (await apps.Get(id)).code);
            Assert.NotEqual(0, (await apps.Update(App(id, 11))).code);
            Assert.NotEqual(0, (await apps.Delete(id)).code);
        }
        Assert.NotEqual(0, (await apps.Add(App(0))).code);
        Assert.NotEqual(0, (await apps.Add(App(0, 11, 12))).code);
        Assert.NotEqual(0, (await apps.Update(App(101, 11, 12))).code);
        var modified = App(101, 21);
        modified.ProviderItems[0].ProviderId = 999;
        modified.ProviderItems[0].Type = "Email";
        Assert.NotEqual(0, (await apps.Update(modified)).code);
        modified.ProviderItems[0].ProviderId = 1;
        modified.ProviderItems[0].Type = "Captcha";
        Assert.Equal(0, (await apps.Update(modified)).code);
        Assert.Equal(0, (await apps.Add(App(0, 11))).code);
        Assert.Equal(0, (await apps.Delete(106)).code);
        apps.ControllerContext = ConsoleFor(await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "admin"));
        Assert.Equal(0, (await apps.Get(103)).code);
        Assert.Equal(0, (await apps.Delete(103)).code);
    });
}
