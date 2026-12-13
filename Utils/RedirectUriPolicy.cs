namespace AuthCenter.Utils;

public static class RedirectUriPolicy
{
    public static bool IsAllowed(string? candidate, IEnumerable<string>? registered)
    {
        if (string.IsNullOrWhiteSpace(candidate) || !Uri.TryCreate(candidate, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp)
            || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0)
            return false;
        // No host-only matching, normalization, prefix matching or scheme/port downgrade.
        return registered?.Any(value => string.Equals(value, candidate, StringComparison.Ordinal)) == true;
    }
}
