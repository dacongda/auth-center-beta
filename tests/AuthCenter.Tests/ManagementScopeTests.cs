using AuthCenter.Controllers;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using System.Reflection;
using Xunit;

namespace AuthCenter.Tests;

public sealed class ManagementScopeTests
{
    [Theory]
    [InlineData("built-in", 0, true, true, true)]
    [InlineData("built-in", 0, false, false, false)]
    [InlineData("built-in", 7, true, false, false)]
    [InlineData("built-in-copy", 0, true, true, false)]
    [InlineData("company", 0, false, false, false)]
    [InlineData("company", 0, true, true, false)]
    [InlineData("department", 7, true, false, false)]
    public void Only_direct_root_administrators_get_console_privileges(string name, int parentId, bool flag, bool admin, bool platform)
    {
        var user = new User
        {
            GroupId = 31, IsAdmin = flag, Group = new Group { Id = 31, Name = name, ParentId = parentId },
            Roles = [" Admin ", "PLATFORM-admin", "user", " reviewer "]
        };
        var scope = ManagementScope.For(user);
        Assert.Equal(admin, scope.IsAdmin);
        Assert.Equal(platform, scope.IsPlatform);
        Assert.Equal(admin && !platform ? 31 : (int?)null, scope.ManagementGroupId);
        Assert.Equal(platform, scope.ConsoleRoles.Contains(ManagementScope.PlatformRole));
        Assert.Equal(admin, scope.ConsoleRoles.Contains("admin"));
        Assert.Equal(new[] { "reviewer", "employee", admin ? "admin" : "user" },
            AccountSecurity.EffectiveRoles(user, ["reviewer", "employee", "admin", "platform-admin"]));
        user.IsForbidden = true;
        Assert.False(ManagementScope.For(user).IsAdmin);
        user.IsForbidden = false;
        user.GroupId = null;
        Assert.False(ManagementScope.For(user).IsAdmin);
        Assert.False(ManagementScope.Current(null).IsPlatform);
    }

    [Fact]
    public void Login_permissions_use_the_top_organization_not_a_child_or_an_unassigned_user()
    {
        var user = new User { GroupId = 23, Group = new Group { Id = 23, Name = "team", ParentId = 9, TopId = 4 } };
        Assert.True(LoginApplicationRoute.AllowsUser(new Application { GroupIds = [4] }, user));
        Assert.False(LoginApplicationRoute.AllowsUser(new Application { GroupIds = [9, 23] }, user));
        user.Group.TopId = null;
        Assert.False(LoginApplicationRoute.AllowsUser(new Application { GroupIds = [4, 0] }, user));
        user.GroupId = null;
        Assert.False(LoginApplicationRoute.AllowsUser(new Application { GroupIds = [4, 0] }, user));
    }

    [Fact]
    public void Platform_operations_require_the_distinct_console_policy()
    {
        foreach (var type in new[] { typeof(CertController), typeof(ProviderController) })
            Assert.Equal(ManagementScope.PlatformPolicy, type.GetCustomAttribute<AuthorizeAttribute>()?.Policy);
    }

    [Fact]
    public void Audit_is_open_to_administrators_but_not_regular_users()
    {
        var access = typeof(AuditLoggingController).GetMethod(nameof(AuditLoggingController.GetUserSessionList))!
            .GetCustomAttribute<AuthorizeAttribute>();
        Assert.Equal("admin", access?.Roles);
        Assert.Null(access?.Policy);
    }

    [Fact]
    public void Scoped_queries_filter_in_postgres_before_pagination()
    {
        using var db = new AuthCenterDbContext(new DbContextOptionsBuilder<AuthCenterDbContext>()
            .UseNpgsql("Host=offline.invalid;Database=fixture").UseSnakeCaseNamingConvention().Options);
        var scope = ManagementScope.For(new User { IsAdmin = true, GroupId = 2, Group = new Group { Id = 2, Name = "A" } });
        Assert.Contains("WITH RECURSIVE managed", scope.Users(db).Take(10).ToQueryString());
        var sql = scope.Applications(db).Take(10).ToQueryString();
        Assert.Contains("WITH RECURSIVE managed", sql);
        Assert.Contains("default_application_id", sql);
        Assert.Contains("group_ids", sql);
        Assert.Contains("WHERE FALSE", ManagementScope.Current(null).Users(db).ToQueryString());
    }

    [Fact]
    public void Organization_subgroup_scope_is_recursive_and_excludes_the_organization_root()
    {
        using var db = new AuthCenterDbContext(new DbContextOptionsBuilder<AuthCenterDbContext>()
            .UseNpgsql("Host=offline.invalid;Database=fixture").UseSnakeCaseNamingConvention().Options);
        var organization = ManagementScope.For(new User
            { IsAdmin = true, GroupId = 2, Group = new Group { Id = 2, Name = "A" } });
        var sql = organization.ManageablePhysicalGroups(db).ToQueryString();
        Assert.Contains("WITH RECURSIVE managed", sql);
        Assert.Contains("parent_id", sql);
        var platform = ManagementScope.For(new User
            { IsAdmin = true, GroupId = 1, Group = new Group { Id = 1, Name = "built-in" } });
        Assert.DoesNotContain("WITH RECURSIVE", platform.ManageablePhysicalGroups(db).ToQueryString());
        var member = ManagementScope.For(new User { GroupId = 2, Group = new Group { Id = 2, Name = "A" } });
        Assert.Contains("WHERE FALSE", member.ManageablePhysicalGroups(db).ToQueryString());
    }
}
