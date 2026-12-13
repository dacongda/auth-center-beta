using AuthCenter.Controllers;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using System.Data.Common;
using System.Reflection;
using System.Security.Claims;
using Xunit;

namespace AuthCenter.Tests;

public sealed class IdentityFlowRegressionTests
{
    [Fact]
    public void Trusted_provider_and_passkey_subjects_do_not_match_another_accounts_contact()
    {
        var subject = new User { Id = "bound-user" };
        var attacker = new User { Id = "attacker", Email = subject.Id, Phone = subject.Id };
        var users = new[] { attacker, subject }.AsQueryable();
        Assert.Same(subject, users.Single(UserLookupRules.ById(subject.Id)));
        Assert.Null(UserLookupRules.UniqueAlias(users.Where(UserLookupRules.ByAlias(subject.Id)).Take(2).ToArray()));
        using var db = OfflineDatabase();
        var sql = db.User.Where(UserLookupRules.ById(subject.Id)).Select(u => u.Id).ToQueryString();
        Assert.DoesNotContain("email", sql);
        Assert.DoesNotContain("phone", sql);
        Assert.Contains("WHERE", sql);
    }

    [Theory]
    [InlineData("alice@example.test")]
    [InlineData("+8613800000000")]
    public void Public_aliases_reject_cross_column_ambiguity_in_either_order(string alias)
    {
        var contactOwner = new User { Id = "owner", Email = alias, Phone = alias };
        var idOwner = new User { Id = alias };
        foreach (var users in new[] { new[] { idOwner, contactOwner }, new[] { contactOwner, idOwner } })
        {
            var matches = users.AsQueryable().Where(UserLookupRules.ByAlias(alias)).Take(2).ToArray();
            Assert.Null(UserLookupRules.UniqueAlias(matches));
        }
        // One account matching several columns is not ambiguous.
        Assert.Same(contactOwner, UserLookupRules.UniqueAlias(new[] { contactOwner }.AsQueryable()
            .Where(UserLookupRules.ByAlias(alias)).ToArray()));
        Assert.Null(UserLookupRules.UniqueAlias(Array.Empty<User>()));
    }

    [Fact]
    public void Code_login_requires_the_selected_delivery_contact_not_just_a_matching_user_id()
    {
        var user = new User { Id = "alice@example.test", Email = "actual@example.test", Phone = "+8613800000000" };
        Assert.False(UserLookupRules.MatchesCodeDestination(user, user.Id, "Email"));
        Assert.True(UserLookupRules.MatchesCodeDestination(user, user.Email, "Email"));
        Assert.True(UserLookupRules.MatchesCodeDestination(user, user.Phone, "SMS"));
    }

    [Fact]
    public void Client_ids_with_hyphens_are_matched_in_full()
    {
        const string clientId = "97d29744-02b2-4204-987e-114e5cc47bc4";
        var exact = new Application { ClientId = clientId };
        var prefix = new Application { ClientId = "97d29744" };
        Assert.Same(exact, new[] { prefix, exact }.AsQueryable().Single(UserLookupRules.ByClientId(clientId)));
        Assert.Empty(new[] { exact }.AsQueryable().Where(UserLookupRules.ByClientId(clientId + "-suffix")));
        using var db = OfflineDatabase();
        var sql = db.Application.Where(UserLookupRules.ByClientId(clientId)).Select(a => a.Id).ToQueryString();
        Assert.Contains(clientId, sql);
        Assert.DoesNotContain("LIKE", sql);
    }

    [Theory]
    [InlineData("openid", false, false)]
    [InlineData("openid profile", true, false)]
    [InlineData("openid email", false, true)]
    [InlineData("openid email profile", true, true)]
    [InlineData("openid emails profiles", false, false)]
    [InlineData("openid PROFILE EMAIL", false, false)]
    public void Userinfo_only_returns_claims_granted_by_the_access_token(string scope, bool profile, bool email)
    {
        var controller = UserInfoController(new Claim("scope", scope));
        var result = Assert.IsType<JsonResult>(controller.UserInfo());
        var claims = Assert.IsType<Dictionary<string, object?>>(result.Value);
        Assert.Equal("subject", claims["sub"]);
        Assert.Equal(profile, claims.ContainsKey("name"));
        Assert.Equal(email, claims.ContainsKey("email"));
        Assert.Equal(email, claims.ContainsKey("email_verified"));
        Assert.Equal(1 + (profile ? 1 : 0) + (email ? 2 : 0), claims.Count);
        if (profile) Assert.Equal("Private Name", claims["name"]);
        if (email) Assert.Equal(true, claims["email_verified"]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("profile email")]
    [InlineData("OPENID email")]
    public void Userinfo_without_openid_is_an_insufficient_scope_protocol_error(string? scope)
    {
        var controller = UserInfoController(scope is null ? null : new Claim("scope", scope));
        var result = Assert.IsType<ObjectResult>(controller.UserInfo());
        Assert.Equal(StatusCodes.Status403Forbidden, result.StatusCode);
        Assert.Equal("insufficient_scope", result.Value!.GetType().GetProperty("error")!.GetValue(result.Value));
        Assert.Contains("insufficient_scope", controller.Response.Headers.WWWAuthenticate.ToString());
        Assert.Contains("openid", controller.Response.Headers.WWWAuthenticate.ToString());
    }

    [Fact]
    public void Userinfo_does_not_accept_a_string_or_a_different_claim_as_trusted_scope()
    {
        Assert.IsType<ObjectResult>(UserInfoController("openid email profile").UserInfo());
        Assert.IsType<ObjectResult>(UserInfoController(new Claim("role", "openid email profile")).UserInfo());
    }

    [Theory]
    [InlineData("TOTP", true, true, false, "consumed", "consumed")]
    [InlineData("TOTP", true, true, false, "", "")]
    [InlineData("Email", false, true, true, "", "")]
    [InlineData("SMS", true, false, true, "current-hash", "current-hash")]
    [InlineData("TOTP", true, false, false, "current-hash", "")]
    [InlineData("Email", false, true, false, "current-hash", "")]
    [InlineData("SMS", false, false, true, "current-hash", "")]
    public void Disabling_mfa_keeps_the_current_recovery_column_until_the_last_factor_is_disabled(
        string type, bool totp, bool email, bool phone, string currentCode, string expected)
    {
        var current = new User { EnableTotpMfa = totp, EnableEmailMfa = email, EnablePhoneMfa = phone, RecoveryCode = currentCode };
        Assert.Equal(expected, MfaWriteRules.RecoveryCodeAfterDisable(type).Compile()(current));
        using var db = OfflineDatabase();
        var sql = db.User.Select(MfaWriteRules.RecoveryCodeAfterDisable(type)).ToQueryString();
        Assert.Contains("CASE", sql);
        Assert.Contains("THEN u.recovery_code", sql);
        Assert.Contains("ELSE ''", sql);
    }

    [Fact]
    public async Task Recovery_preservation_update_generates_database_column_SQL_without_opening_a_connection()
    {
        var capture = new OfflineCommandCapture();
        using var db = OfflineDatabase(new NeverOpenConnection(), capture);
        var affected = await db.User.Where(MfaWriteRules.CurrentAccount("subject", "generation"))
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(u => u.RecoveryCode, MfaWriteRules.RecoveryCodeAfterDisable("TOTP"))
                .SetProperty(u => u.SecurityStamp, "next-generation"));
        Assert.Equal(1, affected);
        var sql = Assert.IsType<string>(capture.Sql);
        Assert.Contains("UPDATE", sql);
        Assert.Contains("recovery_code = CASE", sql);
        Assert.Contains("THEN u.recovery_code", sql);
        Assert.Contains("ELSE ''", sql);
        Assert.Contains("security_stamp", sql);
        Assert.Contains("is_forbidden", sql);
    }

    [Fact]
    public void Mfa_writes_reject_stale_or_disabled_accounts_and_login_completion_is_async()
    {
        var predicate = MfaWriteRules.CurrentAccount("subject", "generation").Compile();
        Assert.True(predicate(new User { Id = "subject", SecurityStamp = "generation" }));
        Assert.False(predicate(new User { Id = "other", SecurityStamp = "generation" }));
        Assert.False(predicate(new User { Id = "subject", SecurityStamp = "old" }));
        Assert.False(predicate(new User { Id = "subject", SecurityStamp = "generation", IsForbidden = true }));
        var method = typeof(AuthController).GetMethod("HandleUserLogin", BindingFlags.Instance | BindingFlags.NonPublic)!;
        Assert.Equal(typeof(Task<AuthCenter.ViewModels.JSONResult>), method.ReturnType);
    }

    private static UserController UserInfoController(object? scope)
    {
        var controller = new UserController(null!, null!, null!, null!, null!)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        controller.HttpContext.Items["user"] = new User
        {
            Id = "subject", Name = "Private Name", Email = "private@example.test", EmailVerified = true
        };
        controller.HttpContext.Items["scope"] = scope;
        return controller;
    }

    private static AuthCenterDbContext OfflineDatabase(params IInterceptor[] interceptors) => new(
        new DbContextOptionsBuilder<AuthCenterDbContext>()
            .UseNpgsql("Host=not-contacted.example.test;Database=offline;Username=offline;Password=unused")
            .UseSnakeCaseNamingConvention().AddInterceptors(interceptors).Options);

    // Suppress both stages: no sockets, transactions, migrations or production database operations.
    private sealed class NeverOpenConnection : DbConnectionInterceptor
    {
        public override InterceptionResult ConnectionOpening(DbConnection connection, ConnectionEventData eventData, InterceptionResult result)
            => throw new InvalidOperationException("Synchronous database I/O is forbidden in this test");

        public override ValueTask<InterceptionResult> ConnectionOpeningAsync(DbConnection connection, ConnectionEventData eventData,
            InterceptionResult result, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(InterceptionResult.Suppress());
    }

    private sealed class OfflineCommandCapture : DbCommandInterceptor
    {
        public string? Sql { get; private set; }
        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(DbCommand command, CommandEventData eventData,
            InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            Sql = command.CommandText;
            return ValueTask.FromResult(InterceptionResult<int>.SuppressWithResult(1));
        }
    }
}
