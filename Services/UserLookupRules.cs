using AuthCenter.Models;
using System.Linq.Expressions;

namespace AuthCenter.Services;

/// <summary>Trusted internal identities must never be resolved through public login aliases.</summary>
public static class UserLookupRules
{
    public static Expression<Func<User, bool>> ById(string id) => user => user.Id == id;

    public static Expression<Func<User, bool>> ByAlias(string alias) =>
        user => user.Id == alias || user.Email == alias || user.Phone == alias;

    // Callers fetch at most two rows. Multiple matching accounts are rejected, even across columns.
    public static User? UniqueAlias(IReadOnlyList<User> candidates) => candidates.Count == 1 ? candidates[0] : null;

    public static bool MatchesCodeDestination(User user, string destination, string type) =>
        string.Equals(type == "Email" ? user.Email : user.Phone, destination, StringComparison.Ordinal);

    public static bool AllowsLoginCode(Application application, string type) =>
        application.LoginMethods.Any(method => string.Equals(method.Name, "code", StringComparison.OrdinalIgnoreCase)
            && method.Rule switch
            {
                "onlySms" => type == "SMS",
                "onlyEmail" => type == "Email",
                _ => type is "SMS" or "Email"
            });

    public static Expression<Func<Application, bool>> ByClientId(string clientId) => application => application.ClientId == clientId;
}
