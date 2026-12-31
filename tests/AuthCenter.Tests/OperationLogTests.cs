using AuthCenter.Controllers;
using AuthCenter.Data;
using AuthCenter.Handler;
using AuthCenter.HostServices;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Xunit;
using static AuthCenter.Tests.OrganizationDatabaseTests;

namespace AuthCenter.Tests;

public sealed class OperationLogTests
{
    // Hold the first write open, then fail it. No real database or timers are needed to hold up the writer.
    private sealed class DelayedWrite : SaveChangesInterceptor
    {
        public readonly TaskCompletionSource Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly List<Guid> Contexts = [];
        public readonly List<OperationLog> Saved = [];

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData,
            InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            var db = eventData.Context!;
            Contexts.Add(db.ContextId.InstanceId);
            if (Started.TrySetResult())
            {
                await Release.Task.WaitAsync(cancellationToken);
                throw new DbUpdateException("temporary failure");
            }
            var entries = db.ChangeTracker.Entries<OperationLog>().Select(e => e.Entity).ToArray();
            Saved.AddRange(entries);
            return InterceptionResult<int>.SuppressWithResult(entries.Length);
        }
    }

    private static HttpContext Request(string method, string controller, string action)
    {
        var http = new DefaultHttpContext();
        http.Request.Method = method;
        http.Request.QueryString = new("?token=secret");
        http.Request.Headers.Authorization = "secret";
        http.Connection.RemoteIpAddress = IPAddress.Loopback;
        http.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(
            new ControllerActionDescriptor { ControllerName = controller, ActionName = action }), action));
        return http;
    }

    [Fact]
    public async Task Blocked_write_and_full_queue_never_block_requests_and_retry_uses_fresh_scope()
    {
        var capture = new DelayedWrite();
        await using var services = new ServiceCollection().AddDbContext<AuthCenterDbContext>(o =>
            o.UseNpgsql("Host=not-contacted.invalid").AddInterceptors(capture)).BuildServiceProvider();
        var queue = new OperationLogQueue();
        using var writer = new OperationLogWriter(queue, services.GetRequiredService<IServiceScopeFactory>(),
            NullLogger<OperationLogWriter>.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await writer.StartAsync(timeout.Token);
        var pipeline = new OperationAuditMiddleware(http =>
        {
            http.Response.StatusCode = 403;
            return Task.CompletedTask;
        }, queue);
        try
        {
            await pipeline.InvokeAsync(Request("GET", "AuditLogging", "GetOperationLogList"));
            await pipeline.InvokeAsync(Request("POST", "Payment", "Notify"));
            var error = new OperationAuditMiddleware(_ => throw new InvalidOperationException("secret"), queue);
            await Assert.ThrowsAsync<InvalidOperationException>(() => error.InvokeAsync(Request("PUT", "User", "Update")));
            await capture.Started.Task.WaitAsync(timeout.Token);
            for (int i = 0; i < 4100; i++)
            {
                var http = Request("DELETE", "User", "Delete");
                Assert.True(pipeline.InvokeAsync(http).IsCompletedSuccessfully);
                Assert.Equal(403, http.Response.StatusCode);
            }
            Assert.Empty(capture.Saved);
        }
        finally
        {
            capture.Release.TrySetResult();
            await writer.StopAsync(timeout.Token);
        }
        Assert.Equal(4097, capture.Saved.Count);
        Assert.Equal(capture.Contexts.Count, capture.Contexts.Distinct().Count());
        Assert.Equal(500, capture.Saved[0].StatusCode);
        Assert.All(capture.Saved.Skip(1), entry => Assert.Equal(403, entry.StatusCode));
        Assert.All(capture.Saved, entry => Assert.Equal("failure", entry.Outcome));
        Assert.DoesNotContain("secret", JsonSerializer.Serialize(capture.Saved));
    }

    [PostgresFact]
    public Task Real_login_and_edits_audit_business_outcomes_without_credentials() => InSchema(async db =>
    {
        db.Database.Migrate();
        var app = await db.Application.SingleAsync();
        app.ProviderItems.Clear();
        var admin = await db.User.SingleAsync();
        const string password = "Fixture-only-42";
        admin.Password = BCrypt.Net.BCrypt.HashPassword(password, 4);
        admin.PasswordIsInitial = true;
        admin.Email = "alias@example.test";
        db.User.Add(new User { Id = "member", Name = "Member", GroupId = admin.GroupId });
        await db.SaveChangesAsync();

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = AppContext.BaseDirectory });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
        var services = builder.Services;
        services.AddDbContext<AuthCenterDbContext>(o => o.UseNpgsql(db.Database.GetDbConnection()).UseSnakeCaseNamingConvention());
        services.AddDistributedMemoryCache();
        services.AddSession();
        services.AddSingleton(ProtocolTests.FakeDatabase().Database);
        services.AddSingleton<IVerificationCodeService, VerificationCodeService>();
        services.AddScoped<VerificationDeliveryService>();
        services.AddSingleton<OperationLogQueue>();
        services.AddAuthentication(UserRoleAuthorizationHandler.UserRoleSchemeName)
            .AddScheme<AuthenticationSchemeOptions, UserRoleAuthorizationHandler>(UserRoleAuthorizationHandler.UserRoleSchemeName, _ => { });
        services.AddControllers(o => o.Filters.Add<OperationAuditFilter>()).AddApplicationPart(typeof(AuthController).Assembly)
            .ConfigureApiBehaviorOptions(o => o.InvalidModelStateResponseFactory = _ => new JsonResult(JSONResult.ResponseError("invalid")));
        await using var server = builder.Build();
        server.UseRouting();
        server.UseSession();
        server.UseAuthentication();
        server.UseMiddleware<OperationAuditMiddleware>();
        server.UseAuthorization();
        server.MapControllers();
        await server.StartAsync();
        using var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri(server.Urls.Single()) };
        var login = new { name = admin.Email, password, groupName = "built-in", loginMethod = "Password", type = "login" };
        const string url = "/api/auth/login?state=private-state";
        Assert.Equal(HttpStatusCode.Unauthorized, (await http.DeleteAsync("/api/user?id=member")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await http.PostAsJsonAsync(url, new { })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await http.PostAsJsonAsync(url, login)).StatusCode);
        admin.PasswordIsInitial = false;
        admin.EnableTotpMfa = true;
        admin.TotpSecret = "private-totp";
        await db.SaveChangesAsync();
        Assert.Equal(HttpStatusCode.OK, (await http.PostAsJsonAsync(url, login)).StatusCode);
        admin.EnableTotpMfa = false;
        await db.SaveChangesAsync();
        var response = await http.PostAsJsonAsync(url, login);
        var token = (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("data").GetProperty("accessToken").GetString()!;
        http.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", token);
        await http.PutAsJsonAsync("/api/user", new { id = "member", name = "private-name" });
        await http.DeleteAsync("/api/user?id=member&code=private-code");
        await http.DeleteAsync("/api/user?id=admin"); // business error, HTTP 200
        await http.GetAsync("/api/auditLogging/getOperationLogList?page=1&pageSize=20");
        await server.StopAsync();
        Assert.Empty(await db.OperationLogs.ToListAsync());

        // Start the consumer only after all request scopes have ended.
        using var writer = ActivatorUtilities.CreateInstance<OperationLogWriter>(server.Services);
        await writer.StartAsync(default);
        await writer.StopAsync(default);
        var logs = await db.OperationLogs.ToListAsync();
        Assert.Equal(8, logs.Count);
        Assert.Contains(logs, l => l.Operation == "User.Delete" && l.StatusCode == 401 && l.Outcome == "failure");
        Assert.Contains(logs, l => l.Operation == "User.Delete" && l.TargetId == "admin" && l.StatusCode == 200 && l.Outcome == "failure");
        Assert.Contains(logs, l => l.Operation == "Auth.Login" && l.UserId == null && l.Outcome == "failure");
        foreach (var outcome in new[] { "passwordChangeRequired", "mfaRequired", "success" })
            Assert.Contains(logs, l => l.Operation == "Auth.Login" && l.Outcome == outcome);
        Assert.Contains(logs, l => l.Operation == "User.Update" && l.TargetId == "member" && l.Outcome == "success");
        Assert.Contains(logs, l => l.Operation == "User.Delete" && l.TargetId == "member" && l.Outcome == "success");
        var identified = logs.Where(l => l.UserId != null).ToList();
        Assert.Equal(6, identified.Count);
        Assert.All(identified, entry =>
        {
            Assert.Equal("admin", entry.UserId);
            Assert.Equal(admin.GroupId, entry.OrganizationId);
        });
        var json = JsonSerializer.Serialize(logs);
        foreach (var secret in new[] { password, admin.Email, token, "private-", admin.SecurityStamp })
            Assert.DoesNotContain(secret, json);
    });

    [PostgresFact]
    public Task Organization_filter_precedes_account_search_count_and_paging() => InSchema(async db =>
    {
        db.Database.Migrate();
        db.Group.AddRange(new Group { Id = 11, Name = "org" }, new Group { Id = 12, Name = "dept", ParentId = 11 });
        db.User.AddRange(new User { Id = "manager", GroupId = 11, IsAdmin = true }, new User { Id = "alice", GroupId = 12 });
        static OperationLog Row(string? id, int? org) => new()
        {
            UserId = id, OrganizationId = org, Operation = "Auth.Login", Method = "POST",
            Outcome = "failure", StatusCode = 200, TraceId = "test"
        };
        db.OperationLogs.AddRange(Row("alice", 11), Row("alice", 13), Row("manager", 11),
            Row("admin", 11), Row(null, null), Row("deleted", 11));
        await db.SaveChangesAsync();
        var users = await db.User.AsNoTracking().Include(u => u.Group).ToDictionaryAsync(u => u.Id);
        var audit = new AuditLoggingController(db) { ControllerContext = ConsoleFor(users["manager"]) };
        async Task<int> Total(string? id = null)
        {
            var result = await audit.GetOperationLogList(1, 1, id);
            var page = JsonSerializer.SerializeToElement(result.data);
            var count = page.GetProperty("total").GetInt32();
            Assert.Equal(Math.Min(1, count), page.GetProperty("items").GetArrayLength());
            return count;
        }
        Assert.Equal(2, await Total());
        Assert.Equal(1, await Total("alice"));
        Assert.Equal(0, await Total("admin"));
        Assert.NotEqual(0, (await audit.GetOperationLogList(int.MaxValue, 200)).code);
        audit.ControllerContext = ConsoleFor(users["alice"]);
        Assert.NotEqual(0, (await audit.GetOperationLogList(1, 10)).code);
        audit.ControllerContext = ConsoleFor(users["admin"]);
        Assert.Equal(6, await Total());
    });
}
