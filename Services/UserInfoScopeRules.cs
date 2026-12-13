using AuthCenter.Models;
using System.Security.Claims;

namespace AuthCenter.Services;

public static class UserInfoScopeRules
{
    // The bearer handler stores a Claim, not a string. Missing/malformed scope is fail-closed.
    // UserInfo is an OIDC endpoint: a non-openid access token receives insufficient_scope.
    public static Dictionary<string, object?>? Claims(User user, object? scopeItem)
    {
        if (scopeItem is not Claim { Type: "scope" } scope) return null;
        var scopes = scope.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        if (!scopes.Contains("openid")) return null;
        var result = new Dictionary<string, object?> { ["sub"] = user.Id };
        if (scopes.Contains("profile")) result["name"] = user.Name;
        if (scopes.Contains("email"))
        {
            result["email"] = user.Email;
            result["email_verified"] = user.EmailVerified;
        }
        return result;
    }
}
