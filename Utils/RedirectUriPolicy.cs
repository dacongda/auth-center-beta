namespace AuthCenter.Utils;

public static class RedirectUriPolicy
{
    // Compare parsed origins, never string prefixes. Uri.Port includes the default port for the scheme.
    private readonly record struct Site(string Scheme, string Host, int Port);

    public static bool IsValidRegistration(string? value) => TryRegistration(value, out _, out _);

    public static bool IsConcrete(string? value) => TryParse(value, out _, out var suffix) && !suffix.Contains('*');

    public static bool IsOrigin(string? value) => TryParse(value, out _, out var suffix) && suffix.Length == 0;

    public static bool IsAllowed(string? candidate, IEnumerable<string>? registered)
    {
        if (registered is null || !TryParse(candidate, out var target, out var suffix) || suffix.Contains('*')) return false;
        // Ordinary OAuth callbacks remain byte-for-byte matches, including path and query.
        return registered.Any(value => string.Equals(value, candidate, StringComparison.Ordinal)
            || TryRegistration(value, out var site, out var wildcard) && wildcard && site == target);
    }

    public static bool IsOriginAllowed(string? origin, IEnumerable<string>? registered)
    {
        return registered is not null && TryParse(origin, out var source, out var suffix) && suffix.Length == 0
            && registered.Any(value => TryRegistration(value, out var site, out _) && site == source);
    }

    private static bool TryRegistration(string? value, out Site site, out bool wildcard)
    {
        wildcard = false;
        if (!TryParse(value, out site, out var suffix)) return false;
        // Test the original text: normalizing /path/../* must not grant site-wide access.
        wildcard = suffix == "/*";
        return wildcard || !suffix.Contains('*');
    }

    private static bool TryParse(string? value, out Site site, out string suffix)
    {
        site = default;
        suffix = "";
        if (string.IsNullOrEmpty(value) || value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is '\\' or '#'))
            return false;
        var start = value.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? 8
            : value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ? 7 : 0;
        if (start == 0) return false;
        var authority = value.AsSpan(start);
        var split = authority.IndexOfAny('/', '?');
        if (split >= 0)
        {
            suffix = value[(start + split)..];
            authority = authority[..split];
        }
        // Reject even empty userinfo, escaped hosts, IPv6 zone IDs and ambiguous empty ports.
        if (authority.IsEmpty || authority[^1] == ':' || authority.ContainsAny("@%*,")
            || !Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Port <= 0
            || uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
            return false;
        try
        {
            site = new Site(uri.Scheme, uri.IdnHost.ToLowerInvariant(), uri.Port);
            return true;
        }
        catch (UriFormatException) { return false; }
    }
}
