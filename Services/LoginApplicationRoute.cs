using AuthCenter.Models;

namespace AuthCenter.Services;

/// <summary>Resolve display and metadata routes. Token and login requests always use the exact client ID.</summary>
public static class LoginApplicationRoute
{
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
