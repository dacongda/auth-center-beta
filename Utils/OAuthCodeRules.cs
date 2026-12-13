using AuthCenter.Models;
using AuthCenter.ViewModels;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography;
using System.Text;

namespace AuthCenter.Utils;

/// <summary>Pure authorization-code and RFC 7636 rules, shared by issuance and redemption.</summary>
public static class OAuthCodeRules
{
    public static bool ValidatePkceChallenge(string? challenge, string? method)
    {
        if (string.IsNullOrEmpty(challenge))
        {
            return string.IsNullOrEmpty(method);
        }

        return method switch
        {
            null or "" or "plain" => IsVerifier(challenge),
            "S256" => challenge.Length == 43 && challenge.All(IsBase64UrlCharacter),
            _ => false
        };
    }

    public static bool ValidatePkce(string? challenge, string? method, string? verifier)
    {
        if (!ValidatePkceChallenge(challenge, method)) return false;
        // Confidential clients may omit PKCE. A stray verifier cannot introduce a challenge later.
        if (string.IsNullOrEmpty(challenge)) return string.IsNullOrEmpty(verifier);
        if (!IsVerifier(verifier)) return false;

        var actual = method == "S256"
            ? Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier!)))
            : verifier!;
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(challenge), Encoding.ASCII.GetBytes(actual));
    }

    public static bool ValidateBindings(OAuthAuthorizationCode grant, string clientId, string? redirectUri,
        string? requestedScope, string? verifier)
    {
        if (grant.Scope is null || grant.CodeChallenge is null || grant.CodeChallengeMethod is null
            || string.IsNullOrEmpty(grant.ClientId) || string.IsNullOrEmpty(grant.UserId)
            || string.IsNullOrEmpty(grant.SecurityStamp) || string.IsNullOrEmpty(grant.RedirectUri)
            || !string.Equals(grant.ClientId, clientId, StringComparison.Ordinal)
            || !string.Equals(grant.RedirectUri, redirectUri, StringComparison.Ordinal)
            || !ValidatePkce(grant.CodeChallenge, grant.CodeChallengeMethod, verifier)) return false;

        // RFC 6749's code exchange does not grant a new scope. If supplied, it must be the original set.
        return requestedScope is null || ScopeSet(grant.Scope).SetEquals(ScopeSet(requestedScope));
    }

    public static bool ValidateSubject(OAuthAuthorizationCode grant, User? user) => user is not null
        && !user.IsForbidden && user.Id == grant.UserId && !string.IsNullOrEmpty(user.SecurityStamp)
        && string.Equals(user.SecurityStamp, grant.SecurityStamp, StringComparison.Ordinal);

    public static HashSet<string> ScopeSet(string? scope) =>
        new((scope ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries), StringComparer.Ordinal);

    private static bool IsVerifier(string? value) => value is { Length: >= 43 and <= 128 }
        && value.All(c => IsBase64UrlCharacter(c) || c is '.' or '~');

    private static bool IsBase64UrlCharacter(char c) =>
        c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_';
}
