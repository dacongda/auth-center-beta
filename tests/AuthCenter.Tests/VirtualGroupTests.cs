using AuthCenter.Controllers;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using System.IdentityModel.Tokens.Jwt;
using System.Text.Json;
using Xunit;
using static AuthCenter.Tests.OrganizationDatabaseTests;

namespace AuthCenter.Tests;

public class VirtualGroupTests
{
    private static async Task<Dictionary<string, User>> Seed(AuthCenterDbContext db)
    {
        db.Database.Migrate();
        db.Group.AddRange(
            new Group { Id = 10, Name = "org-a", DefaultApplicationId = 1, DefaultRoles = ["root-role"] },
            new Group { Id = 11, Name = "ops", ParentId = 10, TopId = 10, DefaultRoles = ["dept-role"] },
            new Group { Id = 12, Name = "sales", ParentId = 10, TopId = 10 },
            new Group { Id = 20, Name = "org-b", DefaultApplicationId = 1 });
        foreach (var (id, groupId) in new[] { ("manager", 10), ("alice", 11), ("bob", 12), ("other", 20) })
            db.User.Add(new User { Id = id, Name = id, GroupId = groupId, IsAdmin = id == "manager",
                Password = BCrypt.Net.BCrypt.HashPassword("test-password", 4), Roles = ["personal"] });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        return await db.User.AsNoTracking().Include(u => u.Group).ToDictionaryAsync(u => u.Id);
    }

    [PostgresFact]
    public Task Virtual_groups_roll_back_and_reapply_in_one_step() => InSchema(async db =>
    {
        const string previous = "20261215000000_ApplicationGroupRoleRules";
        const string current = "20261216000000_VirtualGroups";
        var latest = db.Database.GetMigrations().Last();
        var users = await Seed(db);
        var controller = new VirtualGroupController(db) { ControllerContext = ConsoleFor(users["admin"]) };
        // A virtual and physical group can share a name. Only the physical group survives rollback.
        Assert.Equal(0, (await controller.Add(new(0, "ops", 10, ["alice"]))).code);
        db.ChangeTracker.Clear();

        // Run the generated scripts without the current-model seeder against the older schema.
        var migrator = db.GetService<IMigrator>();
        await using var command = db.Database.GetDbConnection().CreateCommand();
        command.CommandText = migrator.GenerateScript(latest, current);
        await command.ExecuteNonQueryAsync();
        command.CommandText = migrator.GenerateScript(current, previous);
        await command.ExecuteNonQueryAsync();
        Assert.Equal(previous, (await db.Database.GetAppliedMigrationsAsync()).Last());

        command.CommandText = migrator.GenerateScript(previous, current);
        Assert.DoesNotContain("virtual_group_members", command.CommandText);
        await command.ExecuteNonQueryAsync();
        Assert.Equal(current, (await db.Database.GetAppliedMigrationsAsync()).Last());
        command.CommandText = migrator.GenerateScript(current, latest);
        await command.ExecuteNonQueryAsync();
        Assert.Equal(11, (await db.Group.SingleAsync(g => g.Name == "ops")).Id);
        var alice = await db.User.SingleAsync(u => u.Id == "alice");
        Assert.Equal(11, alice.GroupId);
        Assert.Empty(alice.VirtualGroupIds);
        Assert.Empty((await db.Application.SingleAsync(a => a.Id == 1)).VirtualGroupIds);
    });

    [PostgresFact]
    public Task Shared_group_table_keeps_virtual_paths_out_of_the_physical_tree() => InSchema(async db =>
    {
        var users = await Seed(db);
        var groups = new VirtualGroupController(db) { ControllerContext = ConsoleFor(users["admin"]) };
        var physical = new GroupController(db) { ControllerContext = groups.ControllerContext };
        Assert.Equal(0, (await groups.Add(new(0, "ops", 10, ["alice"]))).code);
        Assert.Equal(0, (await groups.Add(new(0, "ops", 20, []))).code);
        Assert.NotEqual(0, (await groups.Add(new(0, "bad/path", 10, []))).code);
        var group = await db.VirtualGroups.SingleAsync(g => g.RootGroupId == 10);
        Assert.Equal(3, await db.Group.CountAsync(g => g.Name == "ops"));
        Assert.True(group.IsVirtual);
        Assert.Equal("org-a/ops", group.VirtualParentChain);
        Assert.Empty(group.ParentChain);
        Assert.False(await ManagementScope.For(users["admin"]).CanAssignAsync(db, group.Id));
        Assert.NotEqual(0, physical.Delete(group.Id).code);
        Assert.DoesNotContain(Assert.IsType<List<Group>>(physical.GetGroupTree(null, "flat").data), g => g.IsVirtual);
        Assert.Equal(0, physical.Put(new Group { Id = 10, Name = "renamed" }).code);
        Assert.Equal("renamed/ops", group.VirtualParentChain);
        Assert.Equal("renamed/ops", (await db.PhysicalGroups.SingleAsync(g => g.Id == 11)).ParentChain);
        Assert.Equal(0, (await groups.Update(new(group.Id, "review", 10, ["alice"]))).code);
        group.VirtualParentChain = "stale";
        await db.SaveChangesAsync();
        Assert.Equal(0, physical.RefreshChain().code);
        Assert.Equal("renamed/review", (await db.VirtualGroups.AsNoTracking().SingleAsync(g => g.Id == group.Id)).VirtualParentChain);
    });

    [PostgresFact]
    public Task Group_and_user_lists_read_only_visible_memberships_in_bounded_queries() => InSchema(async db =>
    {
        var users = await Seed(db);
        var admin = ConsoleFor(users["admin"]);
        var manager = ConsoleFor(users["manager"]);
        var groups = new VirtualGroupController(db) { ControllerContext = admin };
        Assert.Equal(0, (await groups.Add(new(0, "project", 10, ["alice", "bob"]))).code);
        Assert.Equal(0, (await groups.Add(new(0, "review", 10, ["alice", "manager"]))).code);
        Assert.Equal(0, (await groups.Add(new(0, "external", 20, ["other"]))).code);
        var external = await db.VirtualGroups.Where(g => g.RootGroupId == 20).Select(g => g.Id).SingleAsync();
        // A stale or invalid ID must never leak another organization's name, even in a mixed platform page.
        await db.Database.ExecuteSqlAsync($"""
            UPDATE "user" SET virtual_group_ids = virtual_group_ids || ARRAY[{external}, 9999] WHERE id = 'bob'
            """);

        var commands = new List<string>();
        await using var read = new AuthCenterDbContext(new DbContextOptionsBuilder<AuthCenterDbContext>()
            .UseNpgsql(db.Database.GetDbConnection()).UseSnakeCaseNamingConvention()
            .LogTo(commands.Add, [RelationalEventId.CommandExecuted]).Options);
        var catalog = new VirtualGroupController(read) { ControllerContext = manager };
        var result = JsonSerializer.SerializeToElement((await catalog.List(pageSize: 1, all: true)).data, JsonSerializerOptions.Web);
        Assert.Equal(2, result.GetProperty("total").GetInt32());
        Assert.Equal(2, result.GetProperty("items").GetArrayLength());
        Assert.DoesNotContain("external", result.GetRawText());
        Assert.DoesNotContain("memberCount", result.GetRawText());
        var sql = Assert.Single(commands);
        Assert.DoesNotContain("\"user\"", sql);
        Assert.DoesNotContain("count(", sql, StringComparison.OrdinalIgnoreCase);
        var paged = JsonSerializer.SerializeToElement((await catalog.List(pageSize: 1)).data);
        Assert.Equal(2, paged.GetProperty("total").GetInt32());
        Assert.Single(paged.GetProperty("items").EnumerateArray());

        var accounts = new UserController(null!, null!, read, null!, null!) { ControllerContext = manager };
        Dictionary<string, string[]> Page(int size, int? virtualGroupId = null, int page = 1, int? expectedTotal = null)
        {
            commands.Clear();
            var result = JsonSerializer.SerializeToElement(accounts.List(page, size, null, null, null, virtualGroupId).data,
                JsonSerializerOptions.Web);
            if (expectedTotal.HasValue) Assert.Equal(expectedTotal.Value, result.GetProperty("total").GetInt32());
            var rows = result.GetProperty("items");
            Assert.DoesNotContain("virtualGroupIds", rows.GetRawText());
            return rows.EnumerateArray().ToDictionary(r => r.GetProperty("id").GetString()!,
                r => r.GetProperty("virtualGroupNames").Deserialize<string[]>()!);
        }
        var local = Page(20);
        Assert.Equal(3, commands.Count); // count, user page, one virtual-group lookup
        Assert.Equal(new[] { "project", "review" }, local["alice"]);
        Assert.Equal(new[] { "project" }, local["bob"]);
        Assert.Equal(new[] { "review" }, local["manager"]);
        Assert.False(local.ContainsKey("other"));
        var project = await db.VirtualGroups.Where(g => g.Name == "project").Select(g => g.Id).SingleAsync();
        Assert.Equal("alice", Assert.Single(Page(1, project, expectedTotal: 2)).Key);
        Assert.Equal("bob", Assert.Single(Page(1, project, page: 2, expectedTotal: 2)).Key);
        Assert.Equal(3, commands.Count);
        Assert.All(commands.Take(2), command => Assert.Contains("virtual_group_ids @>", command));
        Assert.Empty(Page(20, external, expectedTotal: 0));
        Assert.Empty(Page(20, 9999, expectedTotal: 0));
        Assert.Empty(Page(20, 11, expectedTotal: 0)); // physical ID

        accounts.ControllerContext = admin;
        Assert.Empty(Page(1)["admin"]);
        Assert.Equal(2, commands.Count); // no virtual memberships on this page
        var all = Page(20);
        Assert.Equal(3, commands.Count);
        Assert.Equal(new[] { "project" }, all["bob"]);
        Assert.Equal(new[] { "external" }, all["other"]);
        Assert.Equal("other", Assert.Single(Page(20, external, expectedTotal: 1)).Key);
        Assert.Equal(0, (await groups.Update(new(project, "renamed", 10, ["bob"]))).code);
        Assert.Equal("bob", Assert.Single(Page(20, project, expectedTotal: 1)).Key);
        var updated = Page(20);
        Assert.Equal(new[] { "review" }, updated["alice"]);
        Assert.Equal(new[] { "renamed" }, updated["bob"]);
    });

    [PostgresFact]
    public Task Membership_is_many_to_many_scoped_and_pruned_on_cross_organization_transfers() => InSchema(async db =>
    {
        var users = await Seed(db);
        var groups = new VirtualGroupController(db) { ControllerContext = ConsoleFor(users["manager"]) };
        Assert.NotEqual(0, (await groups.Candidates(20)).code);
        Assert.DoesNotContain("other", JsonSerializer.Serialize((await groups.Candidates(10)).data));
        Assert.NotEqual(0, (await groups.Add(new(0, "nested", 11, ["alice"]))).code);
        Assert.NotEqual(0, (await groups.Add(new(0, "bad", 10, ["other"]))).code);
        Assert.Equal(0, (await groups.Add(new(0, "project", 10, ["alice", "bob", "alice"]))).code);
        Assert.Equal(0, (await groups.Add(new(0, "review", 10, ["alice"]))).code);
        Task<int[]> Memberships(string uid) => db.User.Where(u => u.Id == uid).Select(u => u.VirtualGroupIds).SingleAsync();
        var id = await db.VirtualGroups.Where(g => g.Name == "project").Select(g => g.Id).SingleAsync();
        var review = await db.VirtualGroups.Where(g => g.Name == "review").Select(g => g.Id).SingleAsync();
        Assert.Equal(new[] { id, review }, await Memberships("alice"));
        Assert.Equal(new[] { id }, await Memberships("bob"));
        Assert.Equal(2, JsonSerializer.SerializeToElement((await groups.Get(id)).data).GetProperty("members").GetArrayLength());
        Assert.NotEqual(0, (await groups.Update(new(id, "bad", 10, ["other"]))).code);
        Assert.Equal(0, (await groups.Update(new(id, "renamed", 10, ["bob"]))).code);
        Assert.Equal(new[] { review }, await Memberships("alice"));
        Assert.Equal(0, (await groups.Update(new(id, "renamed", 10, ["bob", "alice"]))).code);
        Assert.Equal(new[] { id, review }, await Memberships("alice"));
        Assert.Equal(0, (await groups.Delete(review)).code);
        Assert.Equal(new[] { id }, await Memberships("alice"));
        var physical = new GroupController(db) { ControllerContext = ConsoleFor(users["admin"]) };
        Assert.NotEqual(0, physical.Put(new Group { Id = 10, Name = "org-a", ParentId = 20 }).code);
        Assert.Equal(0, physical.Put(new Group { Id = 12, Name = "sales", ParentId = 20 }).code);
        Assert.Empty(await Memberships("bob"));
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var controller = new UserController(null!, cache, db, null!, null!) { ControllerContext = ConsoleFor(users["admin"]) };
        Assert.Equal(0, (await controller.Update(new() { Id = "alice", Name = "Alice", GroupId = 20 })).code);
        Assert.Empty(await Memberships("alice"));
        Assert.Equal(0, (await groups.Delete(id)).code);
    });

    private static SshKeysController SshClient(AuthCenterDbContext db, Application app)
    {
        var http = new DefaultHttpContext();
        http.Items["application"] = app;
        return new SshKeysController(db) { ControllerContext = new() { HttpContext = http } };
    }

    private static JsonElement KeyPage(IActionResult result) => JsonSerializer.SerializeToElement(
        Assert.IsType<JSONResult>(Assert.IsType<OkObjectResult>(result).Value).data, JsonSerializerOptions.Web);

    [PostgresFact]
    public Task Virtual_ssh_grants_are_exact_and_bulk_access_is_opt_in() => InSchema(async db =>
    {
        var users = await Seed(db);
        var groups = new VirtualGroupController(db) { ControllerContext = ConsoleFor(users["manager"]) };
        Assert.Equal(0, (await groups.Add(new(0, "project", 10, ["alice"]))).code);
        Assert.Equal(0, (await groups.Add(new(0, "other-project", 10, ["alice"], true))).code);
        var ids = await db.VirtualGroups.ToDictionaryAsync(g => g.Name, g => g.Id);
        var id = ids["project"];
        var ssh = SshClient(db, new Application { VirtualGroupIds = [id] });
        var regular = SshClient(db, new Application { GroupIds = [10] });
        db.UserSshKeys.Add(new() { UserId = "alice", PublicKey = "alice-key", Fingerprint = "fp" });
        await db.SaveChangesAsync();

        // Neither the physical tree nor another grant for the same member confers access.
        Assert.Equal(403, Assert.IsType<ObjectResult>(await regular.ReadGroup(id, "alice")).StatusCode);
        foreach (var denied in new[] { 10, 11, ids["other-project"] })
            Assert.Equal(403, Assert.IsType<ObjectResult>(await ssh.ReadGroup(denied, "alice")).StatusCode);
        Assert.Equal(403, Assert.IsType<ObjectResult>(await ssh.ReadGroup(id)).StatusCode);
        Assert.Single(KeyPage(await ssh.ReadGroup(id, "alice")).GetProperty("items").EnumerateArray());
        Assert.Empty(KeyPage(await ssh.ReadGroup(id, "bob")).GetProperty("items").EnumerateArray());
        ssh.Request.QueryString = new("?userId=");
        Assert.IsType<BadRequestObjectResult>(await ssh.ReadGroup(id));
        ssh.Request.QueryString = QueryString.Empty;

        Assert.Equal(0, (await groups.Update(new(id, "project", 10, ["alice"], true))).code);
        Assert.Equal(0, (await groups.Update(new(id, "renamed", 10, ["alice"]))).code); // legacy PUT
        var detail = JsonSerializer.SerializeToElement((await groups.Get(id)).data, JsonSerializerOptions.Web);
        Assert.True(detail.GetProperty("allowBulkSshKeys").GetBoolean());
        Assert.Single(KeyPage(await ssh.ReadGroup(id)).GetProperty("items").EnumerateArray());
        Assert.Equal(403, Assert.IsType<ObjectResult>(await regular.ReadGroup(11)).StatusCode);
        Assert.Single(KeyPage(await regular.ReadGroup(10, "alice")).GetProperty("items").EnumerateArray());
        Assert.Equal(0, (await groups.Update(new(id, "renamed", 10, ["alice"], false))).code);
        Assert.Equal(403, Assert.IsType<ObjectResult>(await ssh.ReadGroup(id)).StatusCode);
    });

    [PostgresFact]
    public Task Virtual_ssh_pages_only_include_current_enabled_members_inside_the_organization() => InSchema(async db =>
    {
        var users = await Seed(db);
        var groups = new VirtualGroupController(db) { ControllerContext = ConsoleFor(users["admin"]) };
        Assert.Equal(0, (await groups.Add(new(0, "project", 10, ["alice", "bob"], true))).code);
        var id = await db.VirtualGroups.Select(g => g.Id).SingleAsync();
        var ssh = SshClient(db, new Application { GroupIds = [20], VirtualGroupIds = [id] });
        foreach (var name in new[] { "manager", "alice", "other", "bob" })
            db.UserSshKeys.Add(new() { UserId = name, PublicKey = name + "-key", Fingerprint = name, Name = "private label" });
        await db.SaveChangesAsync();
        // Stale membership and a forged top_id on an unrelated branch must not widen this grant.
        await db.Database.ExecuteSqlAsync($"""
            UPDATE "group" SET parent_id = 999, top_id = 10 WHERE id = 20;
            UPDATE "user" SET virtual_group_ids = ARRAY[{id}] WHERE id = 'other';
            """);
        Assert.IsType<BadRequestObjectResult>(await ssh.ReadGroup(id, limit: 201));
        Assert.IsType<BadRequestObjectResult>(await ssh.ReadGroup(id, afterId: -1));
        var first = KeyPage(await ssh.ReadGroup(id, limit: 1));
        var item = Assert.Single(first.GetProperty("items").EnumerateArray());
        Assert.DoesNotContain("private label", item.GetRawText());
        int cursor = first.GetProperty("nextAfterId").GetInt32();
        Assert.Equal(item.GetProperty("id").GetInt32(), cursor);
        var last = KeyPage(await ssh.ReadGroup(id, afterId: cursor, limit: 1));
        var item2 = Assert.Single(last.GetProperty("items").EnumerateArray());
        Assert.Equal(JsonValueKind.Null, last.GetProperty("nextAfterId").ValueKind);
        Assert.Equal(new[] { "alice", "bob" }, new[] { item, item2 }.Select(i => i.GetProperty("userId").GetString()).Order());
        foreach (var omitted in new[] { "manager", "other" })
            Assert.Empty(KeyPage(await ssh.ReadGroup(id, omitted)).GetProperty("items").EnumerateArray());

        await db.User.Where(u => u.Id == "alice").ExecuteUpdateAsync(set => set.SetProperty(u => u.IsForbidden, true));
        Assert.Empty(KeyPage(await ssh.ReadGroup(id, "alice")).GetProperty("items").EnumerateArray());
        Assert.Equal(0, (await groups.Update(new(id, "project", 10, ["alice"]))).code);
        Assert.Empty(KeyPage(await ssh.ReadGroup(id)).GetProperty("items").EnumerateArray());
        Assert.Empty(KeyPage(await ssh.ReadGroup(id, "bob")).GetProperty("items").EnumerateArray());
    });

    [PostgresFact]
    public Task Virtual_only_clients_restrict_login_without_inheriting_organization_roles() => InSchema(async db =>
    {
        var users = await Seed(db);
        var groups = new VirtualGroupController(db) { ControllerContext = ConsoleFor(users["admin"]) };
        Assert.Equal(0, (await groups.Add(new(0, "project", 10, ["alice"]))).code);
        Assert.Equal(0, (await groups.Add(new(0, "external", 20, ["other"]))).code);
        var ids = await db.VirtualGroups.ToDictionaryAsync(g => g.Name, g => g.Id);
        var project = ids["project"];
        groups.ControllerContext = ConsoleFor(users["manager"]);
        Assert.NotEqual(0, (await groups.Get(ids["external"])).code);
        Assert.DoesNotContain("external", JsonSerializer.Serialize((await groups.List()).data));
        var apps = new ApplicationController(db) { ControllerContext = groups.ControllerContext };
        Assert.DoesNotContain("external", JsonSerializer.Serialize((await apps.Options()).data));
        const string callback = "https://client.example.test/return";
        var app = new Application { Name = "private", ClientId = "my-client", ClientSecret = "secret", CertId = 1,
            LoginFormSetting = new(), LoginMethods = [new("password", "")], RedirectUrls = [callback], Scopes = ["openid"],
            ExpiredSecond = 600, AccessExpiredSecond = 300, VirtualGroupIds = [project, ids["external"]] };
        Assert.NotEqual(0, (await apps.Add(app)).code);
        app.VirtualGroupIds = [project, project];
        Assert.Equal(0, (await apps.Add(app)).code);
        Assert.Equal(project, Assert.Single(Assert.IsType<Application>((await apps.Get(app.Id)).data).VirtualGroupIds));
        Assert.NotEqual(0, (await groups.Delete(project)).code);
        var physical = new GroupController(db);
        foreach (var route in new[] { "my-client", "my-client-org-a" })
        {
            var result = await physical.GetGroupWithApplication(null, route, null);
            Assert.Equal(0, result.code);
            var json = JsonSerializer.SerializeToElement(result.data, JsonSerializerOptions.Web);
            Assert.Equal("org-a", json.GetProperty("name").GetString());
            Assert.DoesNotContain("virtualGroup", json.GetRawText());
        }
        Assert.NotEqual(0, (await physical.GetGroupWithApplication("org-b", "my-client", null)).code);

        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var (redis, _) = ProtocolTests.FakeDatabase();
        var http = new DefaultHttpContext();
        http.Request.Scheme = "https";
        http.Request.Host = new HostString("issuer.example.test");
        http.Request.QueryString = new($"?client_id=my-client&redirect_uri={callback}&response_type=id_token%20token&scope=openid");
        var config = new ConfigurationBuilder().Build();
        var auth = new AuthController(null!, cache, db, config, redis, null!, null!) { ControllerContext = new() { HttpContext = http } };
        var login = new LoginUser { Name = "bob", GroupName = "org-a", LoginMethod = "Password", Password = "test-password", Type = "oauth" };
        Assert.NotEqual(0, (await auth.Login(login)).code);
        login.Name = "alice";
        var issued = Assert.IsType<Dictionary<string, string>>((await auth.Login(login)).data);
        var roles = new JwtSecurityToken(issued["id_token"]).Claims.Where(c => c.Type == "role").Select(c => c.Value);
        Assert.Equal(new[] { "personal", "user" }, roles);
        Assert.Contains("root-role", await AccountSecurity.EffectiveRolesAsync(db, users["alice"]));
        http.Items["application"] = await db.Application.AsNoTracking().Include(a => a.Cert).SingleAsync(a => a.Id == app.Id);
        var oauth = new OAuthController(cache, db, config, redis) { ControllerContext = auth.ControllerContext };
        async Task<bool> Active() => JsonSerializer.SerializeToElement(
            Assert.IsType<JsonResult>(await oauth.Introspection(issued["token"], null)).Value).GetProperty("active").GetBoolean();
        Assert.True(await Active());
        Assert.Equal(0, (await groups.Update(new(project, "project", 10, ["bob"]))).code);
        users = await db.User.AsNoTracking().Include(u => u.Group).ToDictionaryAsync(u => u.Id);
        Assert.False(await Active());
        Assert.NotEqual(0, (await auth.Login(login)).code);
        app.GroupIds = [10];
        app.GroupRoleRules = [new() { GroupId = 10, Roles = [] }];
        Assert.NotNull(await ApplicationRolePolicy.AuthorizedRolesAsync(db, app, users["bob"]));
        Assert.Null(await ApplicationRolePolicy.AuthorizedRolesAsync(db, app, users["alice"]));
        app.GroupRoleRules.Clear();
        Assert.Contains("dept-role", (await ApplicationRolePolicy.AuthorizedRolesAsync(db, app, users["alice"]))!);
        app.VirtualGroupIds = [project, ids["external"]];
        await db.SaveChangesAsync();
        Assert.NotEqual(0, (await apps.Get(app.Id)).code);
    });

    [PostgresFact]
    public Task Stale_group_references_do_not_hide_virtual_only_apps_or_block_saves() => InSchema(async db =>
    {
        var users = await Seed(db);
        var groups = new VirtualGroupController(db) { ControllerContext = ConsoleFor(users["admin"]) };
        Assert.Equal(0, (await groups.Add(new(0, "project", 10, ["alice"]))).code);
        var project = await db.VirtualGroups.Where(g => g.Name == "project").Select(g => g.Id).SingleAsync();
        var managerApps = new ApplicationController(db) { ControllerContext = ConsoleFor(users["manager"]) };
        var app = new Application
        {
            Name = "legacy", ClientId = "legacy-client", ClientSecret = "secret", CertId = 1,
            LoginFormSetting = new(), LoginMethods = [new("password", "")], Scopes = ["openid"],
            VirtualGroupIds = [project]
        };
        Assert.Equal(0, (await managerApps.Add(app)).code);
        var id = app.Id;
        await db.Database.ExecuteSqlAsync($"UPDATE application SET group_ids = ARRAY[9999] WHERE id = {id}");
        db.ChangeTracker.Clear();
        var manager = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "manager");
        var platform = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "admin");
        managerApps.ControllerContext = ConsoleFor(manager);

        var listed = JsonSerializer.SerializeToElement((await managerApps.List(1, 10)).data, JsonSerializerOptions.Web);
        Assert.Equal(1, listed.GetProperty("total").GetInt32());
        Assert.Equal(0, (await managerApps.Get(id)).code);
        var loaded = JsonSerializer.Deserialize<Application>(
            JsonSerializer.Serialize((await managerApps.Get(id)).data, JsonSerializerOptions.Web), JsonSerializerOptions.Web)!;
        Assert.Equal(new[] { 9999 }, loaded.GroupIds);
        Assert.Equal(new[] { project }, loaded.VirtualGroupIds);
        Assert.Equal(0, (await managerApps.Update(loaded)).code);
        var stored = await db.Application.AsNoTracking().SingleAsync(a => a.Id == id);
        Assert.Empty(stored.GroupIds);
        Assert.Equal(new[] { project }, stored.VirtualGroupIds);

        // Platform (built-in) administrators must also be able to save a legacy row containing
        // a removed group ID; the dead ID is removed instead of rejecting the entire edit.
        db.Application.Add(new Application
        {
            Name = "platform-legacy", ClientId = "platform-legacy", ClientSecret = "secret", CertId = 1,
            LoginFormSetting = new(), LoginMethods = [new("password", "")], Scopes = ["openid"],
            GroupIds = [9998], VirtualGroupIds = [project]
        });
        await db.SaveChangesAsync();
        var legacyId = await db.Application.Where(a => a.ClientId == "platform-legacy").Select(a => a.Id).SingleAsync();
        db.ChangeTracker.Clear();
        var platformApps = new ApplicationController(db) { ControllerContext = ConsoleFor(platform) };
        var legacy = JsonSerializer.Deserialize<Application>(
            JsonSerializer.Serialize((await platformApps.Get(legacyId)).data, JsonSerializerOptions.Web), JsonSerializerOptions.Web)!;
        Assert.Equal(new[] { 9998 }, legacy.GroupIds);
        Assert.Equal(0, (await platformApps.Update(legacy)).code);
        stored = await db.Application.AsNoTracking().SingleAsync(a => a.Id == legacyId);
        Assert.Empty(stored.GroupIds);
        Assert.Equal(new[] { project }, stored.VirtualGroupIds);
    });

    [PostgresFact]
    public Task Deleting_a_physical_group_removes_application_grants_and_role_rules() => InSchema(async db =>
    {
        var users = await Seed(db);
        db.Group.Add(new Group
        {
            Id = 13, Name = "temporary", DisplayName = "temporary", ParentId = 10, TopId = 10,
            ParentChain = "org-a/temporary"
        });
        db.Application.Add(new Application
        {
            Name = "cleanup", ClientId = "cleanup-client", ClientSecret = "secret", CertId = 1,
            LoginFormSetting = new(), LoginMethods = [new("password", "")], Scopes = ["openid"],
            GroupIds = [11, 13],
            GroupRoleRules = [new() { GroupId = 11, Roles = ["user"] }, new() { GroupId = 13, Roles = ["user"] }]
        });
        await db.SaveChangesAsync();
        var appId = await db.Application.Where(a => a.ClientId == "cleanup-client").Select(a => a.Id).SingleAsync();
        db.ChangeTracker.Clear();
        var groups = new GroupController(db) { ControllerContext = ConsoleFor(users["admin"]) };
        Assert.Equal(0, groups.Delete(13).code);
        var stored = await db.Application.AsNoTracking().SingleAsync(a => a.Id == appId);
        Assert.Equal(new[] { 11 }, stored.GroupIds);
        Assert.Equal(11, Assert.Single(stored.GroupRoleRules!).GroupId);
    });

    [PostgresFact]
    public Task Group_member_metadata_is_exact_opt_in_and_limited_to_id_name_email() => InSchema(async db =>
    {
        var users = await Seed(db);
        foreach (var (id, email) in new[] { ("manager", "manager@example.test"), ("alice", "alice@example.test"),
                     ("bob", "bob@example.test"), ("other", "other@example.test") })
            (await db.User.SingleAsync(u => u.Id == id)).Email = email;
        (await db.User.SingleAsync(u => u.Id == "alice")).Phone = "13800000000";
        await db.SaveChangesAsync();
        var groups = new VirtualGroupController(db) { ControllerContext = ConsoleFor(users["admin"]) };
        Assert.Equal(0, (await groups.Add(new(0, "project", 10, ["alice", "bob"]))).code);
        var project = await db.VirtualGroups.Where(g => g.Name == "project").Select(g => g.Id).SingleAsync();
        var app = SshClient(db, new Application { VirtualGroupIds = [project] });
        var regular = SshClient(db, new Application { GroupIds = [10] });
        Assert.Equal(403, Assert.IsType<ObjectResult>(await app.ReadGroupUsers(project)).StatusCode);
        Assert.Equal(0, (await groups.Update(new(project, "project", 10, ["alice", "bob"], true))).code);

        Assert.Equal(403, Assert.IsType<ObjectResult>(await regular.ReadGroupUsers(project)).StatusCode);
        var first = KeyPage(await app.ReadGroupUsers(project, 0, 1));
        Assert.Single(first.GetProperty("items").EnumerateArray());
        Assert.Equal(1, first.GetProperty("nextOffset").GetInt32());
        var paged = await app.ReadGroupUsers(project, 1, 1);
        Assert.Equal(200, Assert.IsType<OkObjectResult>(paged).StatusCode);
        var second = KeyPage(paged);
        var items = first.GetProperty("items").EnumerateArray().Concat(second.GetProperty("items").EnumerateArray()).ToList();
        Assert.Equal(new[] { "alice", "bob" }, items.Select(item => item.GetProperty("id").GetString()));
        Assert.All(items, item =>
        {
            Assert.Equal(new[] { "email", "id", "name" }, item.EnumerateObject().Select(p => p.Name).Order());
            Assert.DoesNotContain("phone", item.GetRawText());
            Assert.DoesNotContain("password", item.GetRawText());
            Assert.DoesNotContain("role", item.GetRawText());
        });
        Assert.Equal("alice@example.test", items[0].GetProperty("email").GetString());
        Assert.DoesNotContain("manager", first.GetRawText());
        Assert.DoesNotContain("other", second.GetRawText());

        await db.User.Where(u => u.Id == "alice").ExecuteUpdateAsync(s => s.SetProperty(u => u.IsForbidden, true));
        var afterDisable = KeyPage(await app.ReadGroupUsers(project));
        Assert.Equal("bob", Assert.Single(afterDisable.GetProperty("items").EnumerateArray()).GetProperty("id").GetString());

        await db.Group.Where(g => g.Id == 10 || g.Id == 12).ExecuteUpdateAsync(s => s.SetProperty(g => g.AllowBulkSshKeys, true));
        var physical = KeyPage(await regular.ReadGroupUsers(10));
        Assert.Equal(new[] { "bob", "manager" },
            physical.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetString()).Order());
    });
}
