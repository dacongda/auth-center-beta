using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Services;

/// <summary>Resolve login organizations. Token and login requests always use the exact client ID.</summary>
public static class LoginApplicationRoute
{
    // Organization membership only. Sign-in and protocol grants also require ApplicationRolePolicy.
    public static bool AllowsUser(Application app, User user) =>
        GroupHierarchy.RootId(user) is int rootId && app.GroupIds.Contains(rootId);

    // These queries expose the login organization, never the membership list. They do not grant access.
    public static IQueryable<Application> ForRoot(this IQueryable<Application> apps, AuthCenterDbContext db, int rootId) =>
        apps.Where(a => a.GroupIds.Contains(rootId) || db.VirtualGroups.Any(v => v.RootGroupId == rootId && a.VirtualGroupIds.Contains(v.Id)));

    public static Task<bool> HasOrganizationAsync(AuthCenterDbContext db, Application app, int rootId) =>
        app.GroupIds.Contains(rootId) ? Task.FromResult(true) : db.VirtualGroups.AnyAsync(v =>
            v.RootGroupId == rootId && app.VirtualGroupIds.Contains(v.Id));

    public static IQueryable<Group> AllowedGroups(AuthCenterDbContext db, Application app)
    {
        if (app.VirtualGroupIds.Length == 0) return AllowedGroups(db.PhysicalGroups.AsNoTracking(), app.GroupIds);
        var virtualRoots = db.VirtualGroups.Where(v => app.VirtualGroupIds.Contains(v.Id)).Select(v => v.RootGroupId);
        return db.PhysicalGroups.AsNoTracking().Where(g => g.ParentId == 0 && g.DefaultApplicationId != null
            && (app.GroupIds.Contains(g.Id) || virtualRoots.Contains(g.Id))).OrderBy(g => g.Name);
    }

    public static IQueryable<Group> AllowedGroups(IQueryable<Group> groups, int[] groupIds) =>
        groups.Where(g => g.ParentId == 0 && g.DefaultApplicationId != null && groupIds.Contains(g.Id))
            .OrderBy(g => g.Name);

    public static Group? SelectGroup(IReadOnlyList<Group> allowed, string? requested) =>
        requested is null
            ? (allowed.Count == 1 ? allowed[0] : null)
            : allowed.FirstOrDefault(g => g.Name == requested);

    public static (Application? App, string? GroupName) Resolve(
        IQueryable<Application> applications, IQueryable<Group> groups, string route, IQueryable<VirtualGroup>? virtualGroups = null)
    {
        // Client IDs and group names can both contain hyphens. A registered ID has priority.
        var exact = applications.FirstOrDefault(UserLookupRules.ByClientId(route));
        if (exact != null || !route.Contains('-')) return (exact, null);

        // Legacy CAS/SAML links append "-groupName". Only accept an unambiguous, assigned root group.
        var candidates = from app in applications.Where(a => a.ClientId != null && route.StartsWith(a.ClientId + "-"))
                       from groupEntry in groups
                       where groupEntry.ParentId == 0 && app.ClientId + "-" + groupEntry.Name == route
                       select new { App = app, groupEntry.Id, groupEntry.Name };
        var matches = (virtualGroups == null
            ? candidates.Where(c => c.App.GroupIds.Contains(c.Id))
            : candidates.Where(c => c.App.GroupIds.Contains(c.Id) || virtualGroups.Any(v =>
                v.RootGroupId == c.Id && c.App.VirtualGroupIds.Contains(v.Id)))).Take(2).ToList();
        return matches.Count == 1 ? (matches[0].App, matches[0].Name) : (null, null);
    }
}
