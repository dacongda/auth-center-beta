using AuthCenter.Controllers;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using System.ComponentModel.DataAnnotations;
using System.Data;
using System.Data.Common;
using System.Text.Json;
using Xunit;

namespace AuthCenter.Tests;

public sealed class FrontEndContractTests
{
    [Fact]
    public void Login_appearance_survives_both_public_application_projections()
    {
        const string appearance = """{"version":1,"layout":{"mode":"left"},"brand":{"logoLight":"/new.svg"}}""";
        var app = new Application
        {
            ClientId = "app-id", ClientSecret = "server-only", LoginFormSetting = new() { AppearanceJson = appearance }
        };
        foreach (var projection in new object[] { app.GetMaskedApplication(), app.GetMaskedApplicationObj() })
        {
            var json = JsonSerializer.SerializeToElement(projection, JsonSerializerOptions.Web);
            Assert.Equal(appearance, json.GetProperty("loginFormSetting").GetProperty("appearanceJson").GetString());
            Assert.DoesNotContain("server-only", json.GetRawText());
        }
        using var db = TestDb(new QueryCapture());
        var sql = db.Application.Select(a => a.LoginFormSetting.AppearanceJson).ToQueryString();
        Assert.Contains("login_form_setting", sql);
        Assert.Contains("AppearanceJson", sql);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("{\"version\":1}", true)]
    [InlineData("[1]", false)]
    [InlineData("{", false)]
    [InlineData("{\"version\":2,\"applications\":{}}", false)]
    [InlineData("{\"version\":1,\"theme\":{\"__proto__\":{}}}", false)]
    public void Only_supported_appearance_documents_are_accepted(string? json, bool valid)
    {
        var settings = new LoginFormSetting { AppearanceJson = json };
        Assert.Equal(valid, Validator.TryValidateObject(settings, new ValidationContext(settings), [], true));
    }

    [Theory]
    [InlineData("Captcha", "Default", null, true)]
    [InlineData("Captcha", "Default", 10, true)]
    [InlineData("Captcha", "Default", 463, false)]
    [InlineData("Captcha", "Cloudflare", null, true)]
    [InlineData("Email", "SMTP", 465, true)]
    [InlineData("Email", "SMTP", 65536, false)]
    public void Provider_port_validation_depends_on_the_selected_type(string type, string subType, int? port, bool valid)
    {
        var provider = new Provider { Name = "fixture", Type = type, SubType = subType, Port = port };
        Assert.Equal(valid, Validator.TryValidateObject(provider, new ValidationContext(provider), [], true));
    }

    [Fact]
    public void Login_routes_use_exact_ids_before_considering_assigned_root_groups()
    {
        var first = new Application { ClientId = "my-client", GroupIds = [1] };
        var second = new Application { ClientId = "my-client-built", GroupIds = [2] };
        var exact = new Application { ClientId = "my-client-built-in" };
        const string route = "my-client-built-in";
        var groups = new[] { new Group { Id = 1, Name = "built-in" }, new Group { Id = 2, Name = "in" } }.AsQueryable();
        var apps = new[] { first, second }.AsQueryable();
        Assert.Same(exact, LoginApplicationRoute.Resolve(apps.Append(exact), groups, route).App);
        Assert.Null(LoginApplicationRoute.Resolve(apps, groups, route).App);
        var resolved = LoginApplicationRoute.Resolve(new[] { first }.AsQueryable(), groups, route);
        Assert.Same(first, resolved.App);
        Assert.Equal("built-in", resolved.GroupName);
        Assert.Null(LoginApplicationRoute.Resolve(apps, groups, "my-client-in").App);
        Assert.Null(LoginApplicationRoute.Resolve(apps, groups, "my-client-unknown").App);
    }

    [Fact]
    public void Protocol_login_only_auto_selects_a_single_eligible_root_and_never_overrides_an_explicit_name()
    {
        var groups = new[]
        {
            new Group { Id = 7, Name = "manage", DefaultApplicationId = 3 },
            new Group { Id = 1, Name = "built-in", DefaultApplicationId = 1 },
            new Group { Id = 8, Name = "team", ParentId = 7, DefaultApplicationId = 3 },
            new Group { Id = 9, Name = "unconfigured" }
        }.AsQueryable();

        var single = LoginApplicationRoute.AllowedGroups(groups, [7, 7, 8, 9, 99]).ToList();
        Assert.Equal("manage", Assert.Single(single).Name);
        Assert.Equal("manage", LoginApplicationRoute.SelectGroup(single, null)?.Name);
        Assert.Null(LoginApplicationRoute.SelectGroup(single, "built-in"));
        Assert.Empty(LoginApplicationRoute.AllowedGroups(groups, [8, 9]));
        Assert.Empty(LoginApplicationRoute.AllowedGroups(groups, []));

        var multiple = LoginApplicationRoute.AllowedGroups(groups, [7, 1]).ToList();
        Assert.Equal(new[] { "built-in", "manage" }, multiple.Select(g => g.Name));
        Assert.Null(LoginApplicationRoute.SelectGroup(multiple, null));
        Assert.Equal("manage", LoginApplicationRoute.SelectGroup(multiple, "manage")?.Name);
        Assert.Null(LoginApplicationRoute.SelectGroup(multiple, "team"));
    }

    [Theory]
    [InlineData("", true, true)]
    [InlineData("all", true, true)]
    [InlineData("onlySms", true, false)]
    [InlineData("onlyEmail", false, true)]
    public void Login_code_channels_follow_the_configured_method(string rule, bool sms, bool email)
    {
        var app = new Application { LoginMethods = [new("code", rule)] };
        Assert.Equal(sms, UserLookupRules.AllowsLoginCode(app, "SMS"));
        Assert.Equal(email, UserLookupRules.AllowsLoginCode(app, "Email"));
        app.LoginMethods.Clear();
        Assert.False(UserLookupRules.AllowsLoginCode(app, "Email"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Passkey_account_verification_only_considers_aliases_when_requested(bool allowAlias)
    {
        var capture = new QueryCapture();
        using var db = TestDb(capture);
        var controller = new Fido2Controller(db, null!, null!, null!, null!, null!);
        var missing = await controller.GetAssertionOptions("100-01", allowAlias);
        Assert.NotEqual(0, missing.code);
        var sql = Assert.Single(capture.Commands);
        var predicate = sql[sql.IndexOf("WHERE", StringComparison.Ordinal)..];
        Assert.Equal(allowAlias, predicate.Contains("email"));
        Assert.Equal(allowAlias, predicate.Contains("phone"));
    }

    [Fact]
    public void Group_and_metadata_lookups_translate_to_postgres_and_empty_trees_are_valid()
    {
        var capture = new QueryCapture();
        using var db = TestDb(capture);
        var controller = new GroupController(db);
        var tree = controller.GetGroupTree(null);
        Assert.Equal(0, tree.code);
        Assert.Empty(Assert.IsType<List<Group>>(tree.data));
        var (app, _) = LoginApplicationRoute.Resolve(db.Application.AsNoTracking().Include(a => a.Cert),
            db.Group.AsNoTracking(), "my-client-built-in");
        Assert.Null(app);
        Assert.Contains("group_ids", capture.Commands.Last());
        Assert.Contains("parent_id", capture.Commands.Last());
        var sql = LoginApplicationRoute.AllowedGroups(db.Group, [7, 1]).ToQueryString();
        Assert.Contains("parent_id = 0", sql);
        Assert.Contains("default_application_id IS NOT NULL", sql);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Audit_total_and_page_use_the_same_login_session_filter(bool platform)
    {
        var capture = new QueryCapture();
        using var db = TestDb(capture);
        var controller = new AuditLoggingController(db)
            { ControllerContext = new() { HttpContext = new Microsoft.AspNetCore.Http.DefaultHttpContext() } };
        controller.HttpContext.Items["user"] = new User
        {
            GroupId = 7, IsAdmin = true, Group = new Group { Id = 7, Name = platform ? "built-in" : "company" }
        };
        var result = await controller.GetUserSessionList(2, 20);
        Assert.Equal(0, result.code);
        Assert.Equal(2, capture.Commands.Count);
        Assert.All(capture.Commands, sql =>
        {
            Assert.Contains("user_sessions", sql);
            Assert.Contains("login_type", sql);
            Assert.DoesNotContain("FROM application", sql);
            Assert.Equal(!platform, sql.Contains("WITH RECURSIVE managed"));
            if (!platform) Assert.DoesNotContain("login_token", sql);
        });
        Assert.Contains("OFFSET", capture.Commands[1]);
        Assert.Contains("ORDER BY", capture.Commands[1]);
    }

    [Theory]
    [InlineData(false, false, null, 403, 1)]
    [InlineData(true, false, null, 403, 1)]
    [InlineData(true, false, "alice", 200, 2)]
    [InlineData(true, true, null, 200, 2)]
    public async Task Ssh_keys_are_only_queried_for_authorized_group_and_read_mode(
        bool assigned, bool bulk, string? userId, int status, int queries)
    {
        var capture = new QueryCapture { AllowBulkSshKeys = bulk };
        using var db = TestDb(capture);
        var controller = new SshKeysController(db)
            { ControllerContext = new() { HttpContext = new Microsoft.AspNetCore.Http.DefaultHttpContext() } };
        controller.HttpContext.Items["application"] = new Application { GroupIds = assigned ? [8] : [9] };
        var result = Assert.IsAssignableFrom<Microsoft.AspNetCore.Mvc.ObjectResult>(await controller.ReadGroup(8, userId));
        Assert.Equal(status, result.StatusCode);
        Assert.Equal(queries, capture.Commands.Count);
        if (status == 200)
        {
            var sql = capture.Commands.Last();
            Assert.Contains("user_ssh_keys", sql);
            Assert.Contains("group_id", sql);
            Assert.Contains("is_forbidden", sql);
            Assert.Contains("WITH RECURSIVE permitted", sql);
            Assert.Contains("g.parent_id = p.id", sql);
            Assert.Contains("LIMIT", sql);
        }
        Assert.DoesNotContain("user_ssh_keys", db.User.AsNoTracking().ToQueryString());
    }

    // Run the real Npgsql query translator with empty local result sets, never a live database.
    private static AuthCenterDbContext TestDb(QueryCapture capture) => new(
        new DbContextOptionsBuilder<AuthCenterDbContext>()
            .UseNpgsql("Host=offline.invalid;Database=fixture").UseSnakeCaseNamingConvention()
            .AddInterceptors(new SuppressOpen(), capture).Options);

    private sealed class SuppressOpen : DbConnectionInterceptor
    {
        public override InterceptionResult ConnectionOpening(DbConnection connection, ConnectionEventData eventData,
            InterceptionResult result) => InterceptionResult.Suppress();
        public override ValueTask<InterceptionResult> ConnectionOpeningAsync(DbConnection connection, ConnectionEventData eventData,
            InterceptionResult result, CancellationToken cancellationToken = default) => ValueTask.FromResult(InterceptionResult.Suppress());
    }

    private sealed class QueryCapture : DbCommandInterceptor
    {
        public List<string> Commands { get; } = [];
        public bool AllowBulkSshKeys { get; init; }
        private InterceptionResult<DbDataReader> Read(DbCommand command)
        {
            Commands.Add(command.CommandText);
            var rows = new DataTable();
            if (command.CommandText.Contains("WITH RECURSIVE permitted", StringComparison.Ordinal)
                && !command.CommandText.Contains("user_ssh_keys", StringComparison.Ordinal))
            {
                rows.Columns.Add("exists", typeof(bool));
                rows.Rows.Add(false);
                return InterceptionResult<DbDataReader>.SuppressWithResult(rows.CreateDataReader());
            }
            if (command.CommandText.Contains("SELECT g.allow_bulk_ssh_keys", StringComparison.Ordinal))
            {
                rows.Columns.Add("allow_bulk_ssh_keys", typeof(bool));
                rows.Rows.Add(AllowBulkSshKeys);
                return InterceptionResult<DbDataReader>.SuppressWithResult(rows.CreateDataReader());
            }
            rows.Columns.Add("count", typeof(int));
            if (command.CommandText.Contains("count(", StringComparison.OrdinalIgnoreCase)) rows.Rows.Add(0);
            return InterceptionResult<DbDataReader>.SuppressWithResult(rows.CreateDataReader());
        }
        public override InterceptionResult<DbDataReader> ReaderExecuting(DbCommand command, CommandEventData eventData,
            InterceptionResult<DbDataReader> result) => Read(command);
        public override ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(DbCommand command,
            CommandEventData eventData, InterceptionResult<DbDataReader> result, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(Read(command));
    }
}
