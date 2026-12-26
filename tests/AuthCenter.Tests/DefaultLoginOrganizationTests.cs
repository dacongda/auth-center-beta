using AuthCenter.Controllers;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using System.Reflection;
using System.Text.Json;
using Xunit;
using static AuthCenter.Tests.OrganizationDatabaseTests;

namespace AuthCenter.Tests;

public sealed class DefaultLoginOrganizationTests
{
    private static Application App(int id, params int[] groups) => new()
    {
        Id = id, Name = $"app{id}", ClientId = $"client{id}", ClientSecret = $"secret{id}", CertId = 1,
        GroupIds = groups, Scopes = ["openid"], LoginFormSetting = new(), LoginMethods = [new("password", "")],
        ProviderItems = [new ProviderItem { ProviderId = 1, Type = "Captcha", Rule = ["Number"] }]
    };

    [Fact]
    public void Settings_controller_requires_the_platform_administration_policy()
    {
        Assert.Equal(ManagementScope.PlatformPolicy,
            typeof(SystemSettingsController).GetCustomAttribute<AuthorizeAttribute>()?.Policy);
    }

    [Fact]
    public async Task Settings_endpoints_forbid_anonymous_and_organization_administrators()
    {
        foreach (var context in new[]
        {
            new ControllerContext { HttpContext = new DefaultHttpContext() },
            ConsoleFor(new User
            {
                Id = "manager", Name = "manager", GroupId = 7, IsAdmin = true, Roles = ["personal"],
                Group = new Group { Id = 7, Name = "company", ParentId = 0 }
            }),
        })
        {
            var controller = new SystemSettingsController(null!) { ControllerContext = context };
            Assert.IsType<ForbidResult>(await controller.GetLoginOrganization(default));
            Assert.IsType<ForbidResult>(await controller.UpdateLoginOrganization(
                new SystemSettingsController.LoginOrganizationChange(7), default));
        }
    }

    [Fact]
    public void Settings_migration_is_discoverable_and_generates_sql_without_a_database_connection()
    {
        using var db = new AuthCenterDbContext(new DbContextOptionsBuilder<AuthCenterDbContext>()
            .UseNpgsql("Host=not-contacted.example.test;Database=offline;Username=offline;Password=unused")
            .UseSnakeCaseNamingConvention().Options);
        var entity = db.Model.FindEntityType(typeof(SystemSetting))!;
        Assert.Equal("system_settings", entity.GetTableName());
        var foreignKey = Assert.Single(entity.GetForeignKeys());
        Assert.Equal(DeleteBehavior.SetNull, foreignKey.DeleteBehavior);
        var migrations = db.GetService<IMigrationsAssembly>();
        var differ = db.GetService<IMigrationsModelDiffer>();
        var snapshot = migrations.ModelSnapshot?.Model;
        var snapshotModel = snapshot is null ? null
            : db.GetService<IModelRuntimeInitializer>().Initialize(
                snapshot is Microsoft.EntityFrameworkCore.Metadata.IMutableModel mutable ? mutable.FinalizeModel() : snapshot);
        var designModel = db.GetService<Microsoft.EntityFrameworkCore.Metadata.IDesignTimeModel>().Model;
        var differences = differ.GetDifferences(snapshotModel?.GetRelationalModel(), designModel.GetRelationalModel());
        Assert.True(differences.Count == 0, string.Join("\n", differences.Select(d =>
            JsonSerializer.Serialize(d, d.GetType(), new JsonSerializerOptions { WriteIndented = true }))));
        Assert.Contains("20261225000000_SystemSettings", migrations.Migrations.Keys);
        Assert.Contains("20261226000000_DefaultLoginUserChoice", migrations.Migrations.Keys);
        var sql = db.GetService<IMigrator>().GenerateScript("20261219000600_PaymentOrderTokens", "20261226000000_DefaultLoginUserChoice");
        Assert.Contains("CREATE TABLE system_settings", sql);
        Assert.Contains("ADD COLUMN allow_user_choice", sql);
        Assert.Contains("CREATE INDEX ix_system_settings_default_login_group_id", sql);
        Assert.Contains("REFERENCES \"group\"(id) ON DELETE SET NULL", sql);
        Assert.Contains("CHECK (id = 1)", sql);
    }

    [PostgresFact]
    public Task Default_login_organization_setting_lifecycle_falls_back_to_built_in() => InSchema(async db =>
    {
        db.Database.Migrate();
        var builtIn = await db.PhysicalGroups.SingleAsync(g => g.Name == ManagementScope.BuiltInName);
        var app = await db.Application.SingleAsync(a => a.Id == 1);
        app.GroupIds = [builtIn.Id, 100, 103, 104, 105];
        db.Application.Add(App(2, builtIn.Id, 100));
        db.Group.AddRange(
            new Group { Id = 100, Name = "acme", DisplayName = "Acme", DefaultApplicationId = 1, DefaultRoles = ["user"] },
            new Group { Id = 101, Name = "draft", DisplayName = "Draft", DefaultRoles = ["user"] },
            new Group { Id = 102, Name = "team", DisplayName = "Team", ParentId = 100, TopId = 100, DefaultApplicationId = 1, DefaultRoles = ["user"] },
            new Group { Id = 103, Name = "beta", DisplayName = "Beta", DefaultApplicationId = 1, DefaultRoles = ["user"] },
            new Group { Id = 104, Name = "gamma", DisplayName = "Gamma", DefaultApplicationId = 1, DefaultRoles = ["user"] },
            new Group { Id = 105, Name = "delta", DisplayName = "Delta", DefaultApplicationId = 1, DefaultRoles = ["user"] });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();

        db.User.Add(new User
        {
            Id = "manager", Name = "manager", GroupId = 100, IsAdmin = true, Roles = ["personal"],
            Password = BCrypt.Net.BCrypt.HashPassword("test-password", 4)
        });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var manager = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "manager");
        var admin = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "admin");

        var anonymous = new GroupController(db);
        async Task<string?> BareName() => JsonSerializer.SerializeToElement(
            (await anonymous.GetGroupWithApplication(null, null, null)).data, JsonSerializerOptions.Web)
            .GetProperty("name").GetString();
        Assert.Equal("built-in", await BareName());

        var settings = new SystemSettingsController(db) { ControllerContext = ConsoleFor(admin) };
        async Task<JsonElement> View()
        {
            var result = Assert.IsType<OkObjectResult>(await settings.GetLoginOrganization(default));
            return JsonSerializer.SerializeToElement(
                Assert.IsType<AuthCenter.ViewModels.JSONResult>(result.Value).data, JsonSerializerOptions.Web);
        }

        var initial = await View();
        Assert.Equal(JsonValueKind.Null, initial.GetProperty("configuredGroupId").ValueKind);
        Assert.Equal("built-in", initial.GetProperty("effectiveGroupName").GetString());
        Assert.False(initial.GetProperty("fallbackToBuiltIn").GetBoolean());
        var options = initial.GetProperty("options").EnumerateArray().ToDictionary(o => o.GetProperty("name").GetString()!);
        Assert.True(options["built-in"].GetProperty("eligible").GetBoolean());
        Assert.True(options["acme"].GetProperty("eligible").GetBoolean());
        Assert.False(options["draft"].GetProperty("hasDefaultApplication").GetBoolean());
        Assert.False(options["draft"].GetProperty("eligible").GetBoolean());

        Assert.IsType<OkObjectResult>(await settings.UpdateLoginOrganization(
            new SystemSettingsController.LoginOrganizationChange(null, true), default));
        var chooser = await View();
        Assert.True(chooser.GetProperty("userChoice").GetBoolean());
        Assert.Equal(JsonValueKind.Null, chooser.GetProperty("effectiveGroupId").ValueKind);
        var chooserBare = await anonymous.GetGroupWithApplication(null, null, null);
        Assert.Equal(0, chooserBare.code);
        var chooserJson = JsonSerializer.SerializeToElement(chooserBare.data, JsonSerializerOptions.Web);
        Assert.Equal("", chooserJson.GetProperty("name").GetString());
        Assert.Equal(5, chooserJson.GetProperty("loginGroups").GetArrayLength());

        foreach (var invalid in new[] { 102, 101, 999, -1 })
            Assert.IsType<BadRequestObjectResult>(await settings.UpdateLoginOrganization(
                new SystemSettingsController.LoginOrganizationChange(invalid), default));
        var managerSettings = new SystemSettingsController(db) { ControllerContext = ConsoleFor(manager) };
        Assert.IsType<ForbidResult>(await managerSettings.UpdateLoginOrganization(
            new SystemSettingsController.LoginOrganizationChange(100), default));

        Assert.IsType<OkObjectResult>(await settings.UpdateLoginOrganization(
            new SystemSettingsController.LoginOrganizationChange(100), default));
        Assert.Equal("acme", (await View()).GetProperty("effectiveGroupName").GetString());
        var stored = await db.SystemSettings.AsNoTracking().SingleAsync();
        Assert.Equal(100, stored.DefaultLoginGroupId);
        Assert.Equal("admin", stored.UpdatedBy);
        Assert.Equal("acme", await BareName());
        var explicitBuiltIn = await anonymous.GetGroupWithApplication("built-in", null, null);
        Assert.Equal("built-in", JsonSerializer.SerializeToElement(explicitBuiltIn.data, JsonSerializerOptions.Web)
            .GetProperty("name").GetString());
        Assert.NotEqual(0, (await anonymous.GetGroupWithApplication("draft", null, null)).code);
        Assert.NotEqual(0, (await anonymous.GetGroupWithApplication("missing", null, null)).code);

        // App-bound login still resolves by client_id rather than the platform default.
        var appRoute = await anonymous.GetGroupWithApplication(null, "client2", null);
        Assert.Equal(0, appRoute.code);
        var appJson = JsonSerializer.SerializeToElement(appRoute.data, JsonSerializerOptions.Web);
        Assert.Equal("", appJson.GetProperty("name").GetString());
        Assert.Equal(2, appJson.GetProperty("loginGroups").GetArrayLength());

        // Renaming keeps the stored ID effective.
        var groupController = new GroupController(db) { ControllerContext = ConsoleFor(admin) };
        Group Input(Group source, Action<Group> change)
        {
            var input = new Group
            {
                Id = source.Id, Name = source.Name, DisplayName = source.DisplayName, ParentId = source.ParentId,
                DefaultApplicationId = source.DefaultApplicationId, DefaultRoles = source.DefaultRoles,
                DisableSignup = source.DisableSignup, AllowBulkSshKeys = source.AllowBulkSshKeys,
                RequireInitialPasswordChange = source.RequireInitialPasswordChange,
                PasswordMinLength = source.PasswordMinLength,
                PasswordRequiredCharacters = source.PasswordRequiredCharacters
            };
            change(input);
            return input;
        }
        var acme = await db.PhysicalGroups.AsNoTracking().SingleAsync(g => g.Id == 100);
        Assert.Equal(0, groupController.Put(Input(acme, g => g.Name = "acme-renamed")).code);
        Assert.Equal("acme-renamed", await BareName());

        // Clearing the default application clears the setting and falls back to built-in.
        acme = await db.PhysicalGroups.AsNoTracking().SingleAsync(g => g.Id == 100);
        Assert.Equal(0, groupController.Put(Input(acme, g => g.DefaultApplicationId = null)).code);
        Assert.Null((await db.SystemSettings.AsNoTracking().SingleAsync()).DefaultLoginGroupId);
        Assert.Equal("built-in", await BareName());

        // Moving a root below another group also clears the setting.
        Assert.Equal(0, groupController.Put(Input(acme, g => g.DefaultApplicationId = 1)).code);
        Assert.IsType<OkObjectResult>(await settings.UpdateLoginOrganization(
            new SystemSettingsController.LoginOrganizationChange(104), default));
        var gamma = await db.PhysicalGroups.AsNoTracking().SingleAsync(g => g.Id == 104);
        Assert.Equal(0, groupController.Put(Input(gamma, g => g.ParentId = 100)).code);
        Assert.Null((await db.SystemSettings.AsNoTracking().SingleAsync()).DefaultLoginGroupId);
        Assert.Equal("built-in", await BareName());

        // Deleting the configured organization clears the setting.
        Assert.IsType<OkObjectResult>(await settings.UpdateLoginOrganization(
            new SystemSettingsController.LoginOrganizationChange(103), default));
        Assert.Equal(0, groupController.Delete(103).code);
        Assert.Null((await db.SystemSettings.AsNoTracking().SingleAsync()).DefaultLoginGroupId);
        Assert.Equal("built-in", await BareName());

        // A stale row (for example after an application authorization change) falls back at read time.
        Assert.IsType<OkObjectResult>(await settings.UpdateLoginOrganization(
            new SystemSettingsController.LoginOrganizationChange(105), default));
        await db.Database.ExecuteSqlAsync($"""UPDATE "group" SET default_application_id = NULL WHERE id = 105;""");
        db.ChangeTracker.Clear();
        var stale = await View();
        Assert.True(stale.GetProperty("fallbackToBuiltIn").GetBoolean());
        Assert.Equal(105, stale.GetProperty("configuredGroupId").GetInt32());
        Assert.Equal("built-in", stale.GetProperty("effectiveGroupName").GetString());
        Assert.Equal("built-in", await BareName());

        // Selecting built-in normalizes to NULL; selecting an eligible organization restores it.
        Assert.IsType<OkObjectResult>(await settings.UpdateLoginOrganization(
            new SystemSettingsController.LoginOrganizationChange(builtIn.Id), default));
        Assert.Null((await db.SystemSettings.AsNoTracking().SingleAsync()).DefaultLoginGroupId);
        Assert.IsType<OkObjectResult>(await settings.UpdateLoginOrganization(
            new SystemSettingsController.LoginOrganizationChange(100), default));
        Assert.Equal(100, (await db.SystemSettings.AsNoTracking().SingleAsync()).DefaultLoginGroupId);
        Assert.IsType<OkObjectResult>(await settings.UpdateLoginOrganization(
            new SystemSettingsController.LoginOrganizationChange(null), default));
        Assert.Null((await db.SystemSettings.AsNoTracking().SingleAsync()).DefaultLoginGroupId);
        Assert.Equal("built-in", await BareName());
    });
}
