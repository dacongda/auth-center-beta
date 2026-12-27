using AuthCenter.Controllers;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using System.Reflection;
using System.Text.Json;
using Xunit;

namespace AuthCenter.Tests;

public sealed class GroupHierarchyTests
{
    private static Group Node(int id, string name, int parentId = 0) =>
        new() { Id = id, Name = name, DisplayName = name, ParentId = parentId };

    private static AuthCenterDbContext OfflineDb() => new(new DbContextOptionsBuilder<AuthCenterDbContext>()
        .UseNpgsql("Host=offline.invalid;Database=fixture").UseSnakeCaseNamingConvention().Options);

    [Fact]
    public void Only_roots_can_select_a_supported_password_hash_method()
    {
        var root = Node(10, "org");
        var input = Node(10, "renamed");
        input.PasswordHashMethod = "unknown";
        Assert.NotNull(GroupHierarchy.Apply([root], root, input));
        Assert.Equal("org", root.Name);
        Assert.Equal("bcrypt", root.PasswordHashMethod);

        input.PasswordHashMethod = "pbkdf2-sha512";
        Assert.Null(GroupHierarchy.Apply([root], root, input));
        Assert.Equal(input.PasswordHashMethod, root.PasswordHashMethod);
        Assert.Null(GroupHierarchy.Apply([root], root, Node(10, "org")));
        Assert.Equal("pbkdf2-sha512", root.PasswordHashMethod);

        var child = Node(20, "department", 10);
        var edit = Node(20, "department", 10);
        edit.PasswordHashMethod = "pbkdf2-sha1";
        Assert.Null(GroupHierarchy.Apply([root, child], child, edit));
        Assert.Equal("bcrypt", child.PasswordHashMethod);
        Assert.Equal("pbkdf2-sha512", root.PasswordHashMethod);
    }

    [Fact]
    public void Creating_a_deep_group_uses_actual_ancestors_and_never_attaches_the_request_graph()
    {
        Group[] groups = [Node(18, "c", 31), Node(31, "b", 22), Node(22, "a", 79), Node(79, "org")];
        groups[0].TopId = 31;
        groups[0].ParentChain = "another/organization";
        var input = new Group
        {
            Id = 79, Name = "d", DisplayName = "D", ParentId = 18, TopId = 1, ParentChain = "forged",
            CreatedAt = DateTime.UnixEpoch, UpdatedAt = DateTime.UnixEpoch, DefaultRoles = ["staff"],
            DefaultApplication = new Application { Name = "injected" }, Children = [Node(900, "injected")]
        };
        var created = Node(0, "");
        Assert.Null(GroupHierarchy.Apply(groups, created, input));
        Assert.Equal(0, created.Id);
        Assert.Equal(79, created.TopId);
        Assert.Equal("org/a/b/c/d", created.ParentChain);
        Assert.Equal("staff", Assert.Single(created.DefaultRoles));
        Assert.Null(created.DefaultApplication);
        Assert.Empty(created.Children!);
        Assert.Null(created.CreatedAt);
        Assert.Null(created.UpdatedAt);

        using var db = OfflineDb();
        db.Group.Add(created);
        Assert.Empty(db.ChangeTracker.Entries<Application>());
        var root = Node(0, "");
        input.ParentId = 0;
        Assert.Null(GroupHierarchy.Apply(groups, root, input));
        Assert.Equal(0, root.TopId);
        Assert.Equal("d", root.ParentChain);
        Assert.Equal("another/organization", groups[0].ParentChain);
    }

    [Fact]
    public void Rename_move_and_promote_rebuild_the_actual_subtree_not_path_prefix_matches()
    {
        var team = Node(20, "ops", 10);
        var child = Node(30, "ops-east", 20);
        var leaf = Node(40, "leaf", 30);
        var unrelated = Node(60, "other", 50);
        Group[] groups = [child, Node(10, "ops-root"), team, leaf, Node(50, "new-root"), unrelated, Node(51, "area", 50)];
        Assert.Equal(0, GroupHierarchy.Refresh(groups));
        child.ParentChain = "stale";
        leaf.TopId = 500;
        unrelated.ParentChain = "ops-root/ops/not-a-child";

        Assert.Null(GroupHierarchy.Apply(groups, team, Node(20, "support", 10)));
        Assert.Equal("ops-root/support", team.ParentChain);
        Assert.Equal("ops-root/support/ops-east/leaf", leaf.ParentChain);
        Assert.Equal(10, leaf.TopId);
        Assert.Equal("ops-root/ops/not-a-child", unrelated.ParentChain);

        Assert.Null(GroupHierarchy.Apply(groups, team, Node(20, "moved", 51)));
        Assert.All(new[] { team, child, leaf }, g => Assert.Equal(50, g.TopId));
        Assert.Equal("new-root/area/moved/ops-east/leaf", leaf.ParentChain);

        Assert.Null(GroupHierarchy.Apply(groups, team, Node(20, "moved")));
        Assert.Equal(0, team.ParentId);
        Assert.Equal(0, team.TopId);
        Assert.Equal("moved", team.ParentChain);
        Assert.Equal(20, child.TopId);
        Assert.Equal(20, leaf.TopId);
        Assert.Equal("moved/ops-east/leaf", leaf.ParentChain);
    }

    [Theory]
    [InlineData(10, "self")]
    [InlineData(12, "descendant")]
    [InlineData(-1, "negative")]
    [InlineData(99, "missing")]
    [InlineData(70, "cyclic-parent")]
    [InlineData(80, "orphaned-parent")]
    [InlineData(90, "invalid-parent-name")]
    [InlineData(0, "org/escape")]
    [InlineData(0, "org\\escape")]
    [InlineData(0, "   ")]
    [InlineData(0, "child")]
    [InlineData(0, "built-in")]
    public void Invalid_edits_do_not_change_any_rows(int parentId, string name)
    {
        var target = Node(10, "target");
        Group[] groups = [target, Node(11, "child", 10), Node(12, "grandchild", 11), Node(70, "loop-a", 71),
            Node(71, "loop-b", 70), Node(80, "orphan", 99), Node(90, "bad/name")];
        var before = JsonSerializer.Serialize(groups);
        Assert.NotNull(GroupHierarchy.Apply(groups, target, Node(10, name, parentId)));
        Assert.Equal(before, JsonSerializer.Serialize(groups));
    }

    [Fact]
    public void Built_in_root_is_identified_by_name_and_parent_not_database_sequence()
    {
        var builtin = Node(45, "built-in");
        var tenant = Node(1, "tenant");
        Group[] groups = [builtin, tenant];
        Assert.True(GroupHierarchy.IsBuiltIn(builtin));
        Assert.False(GroupHierarchy.IsBuiltIn(tenant));
        Assert.False(GroupHierarchy.IsBuiltIn(Node(46, "built-in", 1)));
        Assert.NotNull(GroupHierarchy.Apply(groups, builtin, Node(45, "renamed")));
        Assert.NotNull(GroupHierarchy.Apply(groups, builtin, Node(45, "built-in", 1)));
        Assert.Null(GroupHierarchy.Apply(groups, builtin, new Group { Name = "built-in", DisplayName = "Platform" }));
        Assert.Equal("Platform", builtin.DisplayName);
        Assert.Null(GroupHierarchy.Apply(groups, tenant, Node(1, "renamed")));
    }

    [Fact]
    public void Refresh_repairs_valid_rows_invalidates_unreachable_membership_and_is_idempotent_under_EF_tracking()
    {
        var root = Node(7, "org");
        root.ParentChain = root.Name;
        var leaf = Node(10, "leaf", 9);
        Group[] unreachable = [Node(20, "orphan", 500), Node(21, "orphan-child", 20), Node(22, "a", 23), Node(23, "b", 22)];
        var ambiguous = Node(30, "old/invalid", 7);
        Group[] groups = [root, leaf, Node(9, "team", 8), Node(8, "region", 7), .. unreachable, ambiguous, Node(31, "sub", 30)];
        foreach (var group in groups.Skip(1))
        {
            group.TopId = 42;
            group.ParentChain = "wrong/organization";
        }

        using var db = OfflineDb();
        db.Group.AttachRange(groups);
        Assert.Equal(6, GroupHierarchy.Refresh(groups));
        Assert.Equal("org/region/team/leaf", leaf.ParentChain);
        Assert.Equal(7, leaf.TopId);
        Assert.All(unreachable, g => { Assert.Null(g.TopId); Assert.Empty(g.ParentChain); });
        Assert.Equal(7, ambiguous.TopId);
        Assert.Empty(ambiguous.ParentChain);
        Assert.Empty(groups[^1].ParentChain);
        Assert.True(db.ChangeTracker.HasChanges());
        Assert.Equal(EntityState.Unchanged, db.Entry(root).State);
        db.ChangeTracker.AcceptAllChanges();
        Assert.Equal(6, GroupHierarchy.Refresh(groups));
        Assert.False(db.ChangeTracker.HasChanges());
    }

    [Fact]
    public void Startup_repair_is_a_discoverable_data_only_postgres_migration()
    {
        using var db = OfflineDb();
        var sql = db.GetService<IMigrator>().GenerateScript("20261213000100_UserSshKeyName", "20261214000000_RepairGroupHierarchy");
        Assert.Contains("WITH RECURSIVE", sql);
        Assert.Contains("parent_id = p.id", sql);
        Assert.Contains("LEFT JOIN paths", sql);
        Assert.Contains("IS DISTINCT FROM", sql);
        Assert.DoesNotContain("ALTER TABLE", sql);
    }

    [Fact]
    public void Platform_group_operations_require_the_platform_policy_and_scoped_edits_require_admin()
    {
        foreach (var name in new[] { "GetGroups", "RefreshChain", "Get", "Post", "Put", "Delete" })
        {
            var attribute = typeof(GroupController).GetMethod(name)!.GetCustomAttribute<AuthorizeAttribute>();
            if (name is "GetGroups" or "RefreshChain")
                Assert.Equal(ManagementScope.PlatformPolicy, attribute?.Policy);
            else
            {
                Assert.Equal("admin", attribute?.Roles);
                Assert.Null(attribute?.Policy);
            }
        }
    }

    [Fact]
    public void Password_policy_settings_are_only_applied_to_organization_roots()
    {
        var root = Node(10, "org");
        var child = Node(20, "team", 10);
        Group[] groups = [root, child];

        Assert.Null(GroupHierarchy.Apply(groups, root,
            new Group { Name = root.Name, PasswordMinLength = 24, RequireInitialPasswordChange = false }));
        Assert.Equal(24, root.PasswordMinLength);
        Assert.False(root.RequireInitialPasswordChange);

        Assert.Null(GroupHierarchy.Apply(groups, child,
            new Group { Name = child.Name, ParentId = root.Id, PasswordMinLength = 32, RequireInitialPasswordChange = false }));
        Assert.Equal(8, child.PasswordMinLength);
        Assert.True(child.RequireInitialPasswordChange);
        Assert.Equal(24, root.PasswordMinLength);
        Assert.False(root.RequireInitialPasswordChange);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Public_login_payload_keeps_branding_and_choices_but_not_private_group_or_client_data(bool multiple)
    {
        var org = new Group { Name = "alpha", DisplayName = "Alpha", DefaultRoles = ["private-role"], DisableSignup = true };
        var app = new Application { Name = "brand", ClientSecret = "secret", GroupIds = [1, 2], EnableAuthorizeConfirm = true };
        app.GroupRoleRules = [new() { GroupId = 1, Roles = ["private-role"] }];
        List<Group>? choices = multiple ? [org, Node(2, "beta")] : null;
        var method = typeof(GroupController).GetMethod("LoginContext", BindingFlags.NonPublic | BindingFlags.Instance)!;
        using var db = OfflineDb();
        var result = (JSONResult)method.Invoke(new GroupController(db), [multiple ? null : org, app, choices])!;
        var data = JsonSerializer.SerializeToElement(result.data, JsonSerializerOptions.Web);
        Assert.Equal(multiple ? "" : "alpha", data.GetProperty("name").GetString());
        if (multiple) Assert.Equal(2, data.GetProperty("loginGroups").GetArrayLength());
        else Assert.True(data.GetProperty("disableSignup").GetBoolean());
        var application = data.GetProperty("defaultApplication");
        Assert.Equal("brand", application.GetProperty("name").GetString());
        Assert.True(application.GetProperty("enableAuthorizeConfirm").GetBoolean());
        Assert.False(application.TryGetProperty("clientSecret", out _));
        Assert.False(application.TryGetProperty("groupIds", out _));
        Assert.False(application.TryGetProperty("groupRoleRules", out _));
        Assert.DoesNotContain("private-role", data.GetRawText());
        Assert.DoesNotContain("defaultRoles", data.GetRawText());
        Assert.DoesNotContain("parentChain", data.GetRawText());
        Assert.DoesNotContain("allowBulkSshKeys", data.GetRawText());
    }
}
