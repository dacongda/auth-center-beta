namespace AuthCenter.ViewModels;

/// <summary>The short-lived, server-side authorization grant. Never cache a User entity here.</summary>
public sealed class OAuthAuthorizationCode
{
    public string ClientId { get; set; } = string.Empty;
    public string RedirectUri { get; set; } = string.Empty;
    public string Scope { get; set; } = string.Empty;
    public string? Nonce { get; set; }
    public string CodeChallenge { get; set; } = string.Empty;
    public string CodeChallengeMethod { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public string SecurityStamp { get; set; } = string.Empty;
}
