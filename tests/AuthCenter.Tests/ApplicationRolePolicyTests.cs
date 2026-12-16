using AuthCenter.Models;
using AuthCenter.Services;
using Xunit;

namespace AuthCenter.Tests;

public sealed class ApplicationRolePolicyTests
{
    private static GroupRoleRule Rule(int groupId, params string[] roles) => new() { GroupId = groupId, Roles = roles };

    [Fact]
    public void Rules_are_unique_per_assigned_group_and_reject_invalid_role_names()
    {
        var app = new Application { GroupIds = [1, 2] };
        Assert.Null(ApplicationRolePolicy.NormalizeRules(app));
        app.GroupRoleRules = [Rule(1, " admin ", "reviewer", "reviewer ", "Reviewer"), Rule(2, "user")];
        Assert.Null(ApplicationRolePolicy.NormalizeRules(app));
        Assert.Equal(new[] { "admin", "reviewer", "Reviewer" }, app.GroupRoleRules[0].Roles);
        foreach (var invalid in new[] { Rule(1, "duplicate"), Rule(9, "outside"), Rule(2, null!), Rule(2, " "),
            Rule(2, "valid", null!), Rule(2, "Admin"), Rule(2, "platform-ADMIN"), null })
        {
            app.GroupRoleRules = [Rule(1, "role"), invalid!];
            Assert.NotNull(ApplicationRolePolicy.NormalizeRules(app));
        }
    }

    [Fact]
    public void Explicitly_clearing_a_child_selection_blocks_even_matching_parent_roles_until_reset()
    {
        var root = new Group { Id = 1, Name = "org", DefaultRoles = ["editor"] };
        var child = new Group { Id = 2, ParentId = 1, TopId = 1, Name = "team" };
        var user = new User { GroupId = 2, Group = child };
        var app = new Application { GroupIds = [1, 2], GroupRoleRules = [Rule(1, "editor"), Rule(2)] };
        Assert.Null(ApplicationRolePolicy.NormalizeRules(app));
        Assert.Null(ApplicationRolePolicy.AuthorizedRoles(app, user, [root, child]));
        app.GroupRoleRules.RemoveAt(1);
        Assert.NotNull(ApplicationRolePolicy.AuthorizedRoles(app, user, [root, child]));
    }

    [Fact]
    public void The_same_roles_can_sign_in_to_one_organization_but_not_another()
    {
        var app = new Application { GroupIds = [1, 2, 3], GroupRoleRules = [Rule(1, "sales", "editor"), Rule(2, "Editor")] };
        var user = new User { Roles = ["editor", "other"] };
        string[]? Login(int groupId)
        {
            user.GroupId = groupId;
            user.Group = new Group { Id = groupId, Name = $"org-{groupId}" };
            return ApplicationRolePolicy.AuthorizedRoles(app, user, [user.Group]);
        }
        Assert.Equal(new[] { "editor", "other", "user" }, Login(1));
        Assert.Null(Login(2));
        Assert.NotNull(Login(3)); // No rule in this organization.
        Assert.Null(Login(4));
        user.IsForbidden = true;
        Assert.Null(Login(1));
    }

    [Fact]
    public void Nearest_rule_overrides_ancestors_without_granting_a_new_login_root()
    {
        var root = new Group { Id = 6, Name = "org", DefaultRoles = ["member"] };
        var branch = new Group { Id = 8, Name = "dept", ParentId = 6, DefaultRoles = ["reviewer"] };
        var leaf = new Group { Id = 3, Name = "team", ParentId = 8, TopId = 6, ParentChain = "stale" };
        var user = new User { GroupId = 3, Group = leaf, Roles = ["personal"] };
        var app = new Application { GroupIds = [3, 6, 8], GroupRoleRules = [Rule(6, "member"), Rule(8, "auditor")] };
        string[]? Login() => ApplicationRolePolicy.AuthorizedRoles(app, user, [leaf, root, branch]);
        Assert.Null(Login()); // Matching the parent is not enough when a closer rule applies.
        app.GroupRoleRules.Add(Rule(3, "reviewer"));
        Assert.Equal(new[] { "personal", "member", "reviewer", "user" }, Login());
        branch.DefaultRoles = [];
        Assert.Null(Login());
        app.GroupRoleRules.Clear();
        Assert.NotNull(Login());
        app.GroupIds = [3, 8];
        Assert.Null(Login());
        app.GroupIds = [3, 6, 8];
        leaf.TopId = 8;
        Assert.Null(Login());
        leaf.TopId = 6;
        branch.ParentId = 3;
        Assert.Null(Login());
    }

    [Fact]
    public void Computed_system_roles_cannot_be_forged_and_admins_do_not_bypass_filters()
    {
        var root = new Group { Id = 1, Name = "built-in", DefaultRoles = ["ADMIN"] };
        var user = new User { GroupId = 1, Group = root, Roles = ["admin", "platform-admin"] };
        var app = new Application { GroupIds = [1], GroupRoleRules = [Rule(1, "admin")] };
        Assert.Null(ApplicationRolePolicy.AuthorizedRoles(app, user, [root]));
        user.IsAdmin = true;
        Assert.Equal(new[] { "admin" }, ApplicationRolePolicy.AuthorizedRoles(app, user, [root]));
        app.GroupRoleRules = [Rule(1, "user", "editor")];
        Assert.Null(ApplicationRolePolicy.AuthorizedRoles(app, user, [root]));
    }
}
