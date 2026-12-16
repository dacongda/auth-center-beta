using AuthCenter.Data;
using AuthCenter.Models;

namespace AuthCenter.Services;

/// <summary>Application sign-in restrictions never grant roles or change the roles sent to a client.</summary>
public static class ApplicationRolePolicy
{
    public static string? NormalizeRules(Application app)
    {
        var remaining = app.GroupIds.ToHashSet();
        foreach (var rule in app.GroupRoleRules ?? [])
        {
            if (rule is null || rule.GroupId <= 0 || !remaining.Remove(rule.GroupId))
                return "登录角色规则只能配置给可用群组，且每个群组只能配置一次";

            if (rule.Roles is null || rule.Roles.Any(string.IsNullOrWhiteSpace))
                return "登录角色名不能为空";
            var roles = AccountSecurity.NormalizeRoles(rule.Roles);
            // Only the two computed protocol roles may be used, not forged business-role aliases.
            if (roles.Any(r => r is not ("admin" or "user") && !AccountSecurity.IsBusinessRole(r)))
                return "登录角色只能使用业务角色或系统角色 admin、user";
            rule.Roles = roles;
        }
        return null;
    }

    // Role-only check for callers that don't need claims. Keep unrestricted default applications
    // and existing console sessions on their original authorization path.
    public static async Task<bool> MatchesRulesAsync(AuthCenterDbContext db, Application app, User user) =>
        !user.IsForbidden && (app.GroupRoleRules is not { Count: > 0 } || await AuthorizedRolesAsync(db, app, user) is not null);

    // The same ancestry snapshot supplies both inherited roles and the applicable rule.
    public static async Task<string[]?> AuthorizedRolesAsync(AuthCenterDbContext db, Application app, User user)
    {
        if (user.GroupId is not int id || !LoginApplicationRoute.AllowsUser(app, user)) return null;
        var groups = await AccountSecurity.RoleGroupsAsync(db, id);
        return AuthorizedRoles(app, user, groups);
    }

    public static string[]? AuthorizedRoles(Application app, User user, IReadOnlyList<Group> groups)
    {
        if (user.IsForbidden || user.GroupId is not int id || GroupHierarchy.RootId(user) is not int rootId
            || !app.GroupIds.Contains(rootId)) return null;

        // A subgroup can override a rule but cannot grant access to an unassigned organization.
        // Follow actual parent links, not names, path strings, or the order of the rules.
        var ancestors = groups.ToDictionary(g => g.Id);
        GroupRoleRule? rule = null;
        while (ancestors.Remove(id, out var current))
        {
            rule ??= app.GroupRoleRules?.Find(r => r.GroupId == id);
            if (current.ParentId == 0)
            {
                if (current.Id != rootId || ancestors.Count != 0) return null;
                var roles = AccountSecurity.EffectiveRoles(user, groups.SelectMany(g => g.DefaultRoles));
                return rule is null || rule.Roles.Intersect(roles, StringComparer.Ordinal).Any() ? roles : null;
            }
            id = current.ParentId;
        }
        return null; // Broken or circular ancestry.
    }
}
