using AuthCenter.Models;

namespace AuthCenter.Services;

/// <summary>Resolve login organizations. Token and login requests always use the exact client ID.</summary>
public static class LoginApplicationRoute
{
    // Organization membership only. Sign-in and protocol grants also require ApplicationRolePolicy.
    public static bool AllowsUser(Application app, User user) =>
        GroupHierarchy.RootId(user) is int rootId && app.GroupIds.Contains(rootId);

    // Use the same root/default-application requirements as AuthController.Login.
    public static IQueryable<Group> AllowedGroups(IQueryable<Group> groups, int[] groupIds) =>
        groups.Where(g => g.ParentId == 0 && g.DefaultApplicationId != null && groupIds.Contains(g.Id))
            .OrderBy(g => g.Name);

    public static Group? SelectGroup(IReadOnlyList<Group> allowed, string? requested) =>
        requested is null
            ? (allowed.Count == 1 ? allowed[0] : null)
            : allowed.FirstOrDefault(g => g.Name == requested);

    public static (Application? App, string? GroupName) Resolve(
        IQueryable<Application> applications, IQueryable<Group> groups, string route)
    {
        // Client IDs and group names can both contain hyphens. A registered ID has priority.
        var exact = applications.FirstOrDefault(UserLookupRules.ByClientId(route));
        if (exact != null || !route.Contains('-')) return (exact, null);

        // Legacy CAS/SAML links append "-groupName". Only accept an unambiguous, assigned root group.
        var matches = (from app in applications.Where(a => a.ClientId != null && route.StartsWith(a.ClientId + "-"))
                       from groupEntry in groups
                       where groupEntry.ParentId == 0 && app.GroupIds.Contains(groupEntry.Id)
                           && app.ClientId + "-" + groupEntry.Name == route
                       select new { App = app, groupEntry.Name }).Take(2).ToList();
        return matches.Count == 1 ? (matches[0].App, matches[0].Name) : (null, null);
    }
}
