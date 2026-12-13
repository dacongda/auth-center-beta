namespace AuthCenter.ViewModels;

/// <summary>Local OIDC request binding; nonce is sent to and must be returned by the external issuer.</summary>
public sealed class OidcAuthorizationState
{
    public string CodeVerifier { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string Nonce { get; set; } = string.Empty;
    public string ClientId { get; set; } = string.Empty;
    public string RedirectUri { get; set; } = string.Empty;
}
