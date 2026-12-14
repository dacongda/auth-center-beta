using AuthCenter.Utils;
using AuthCenter.ViewModels;
using Xunit;

namespace AuthCenter.Tests;

public sealed class RedirectOriginTests
{
    private const string Exact = "https://dash.example.test/login/generic_oauth";
    private const string Wildcard = "http://dash.example.test/*";

    [Theory]
    [InlineData("http://dash.example.test/", true)]
    [InlineData("http://dash.example.test", true)]
    [InlineData("http://DASH.example.test:80/another/path?x=1", true)]
    [InlineData("https://dash.example.test/login/generic_oauth", false)]
    [InlineData("http://dash.example.test:8080/return", false)]
    [InlineData("http://child.dash.example.test/return", false)]
    [InlineData("http://dash.example.test.other.test/return", false)]
    [InlineData("http://dash.example.test@other.test/return", false)]
    [InlineData("http://other.test@dash.example.test/return", false)]
    [InlineData("http://@dash.example.test/return", false)]
    [InlineData("http://dash.example.test\\@other.test/return", false)]
    [InlineData("http://dash.example.test/return#fragment", false)]
    [InlineData("http://dash.example.test/return\n", false)]
    [InlineData("http://dash.example.test/*", false)]
    public void Site_wildcard_allows_only_concrete_targets_on_the_same_origin(string candidate, bool expected)
        => Assert.Equal(expected, RedirectUriPolicy.IsAllowed(candidate, [Wildcard]));

    [Theory]
    [InlineData("https://dash.example.test", true)]
    [InlineData("https://DASH.example.test:443", true)]
    [InlineData("http://dash.example.test", false)]
    [InlineData("https://dash.example.test:80", false)]
    [InlineData("https://other.dash.example.test", false)]
    [InlineData("https://dash.example.test.other.test", false)]
    [InlineData("https://dash.example.test/", false)]
    [InlineData("https://dash.example.test/login/generic_oauth", false)]
    [InlineData("https://dash.example.test?x", false)]
    [InlineData("https://dash.example.test,https://other.example.test", false)]
    [InlineData("null", false)]
    [InlineData("*", false)]
    [InlineData(null, false)]
    public void Cors_uses_only_the_registered_origin_and_never_relaxes_exact_callbacks(string? origin, bool expected)
    {
        Assert.Equal(expected, RedirectUriPolicy.IsOriginAllowed(origin, [Exact]));
        Assert.False(RedirectUriPolicy.IsAllowed("https://dash.example.test/other", [Exact]));
        Assert.False(RedirectUriPolicy.IsAllowed(Exact + "?extra=1", [Exact]));
    }

    [Theory]
    [InlineData("*")]
    [InlineData("//dash.example.test/*")]
    [InlineData("https://*.example.test/*")]
    [InlineData("https://dash.example.test:0/*")]
    [InlineData("https://dash.example.test:/*")]
    [InlineData("https://dash.example.test:65536/*")]
    [InlineData("https://dash.example.test/path/*")]
    [InlineData("https://dash.example.test/path/../*")]
    [InlineData("https://dash.example.test/?next=/*")]
    [InlineData("https://dash.example.test/*?next=/")]
    [InlineData("https://dash.example.test/#")]
    [InlineData("https://example.test%2f@dash.example.test/*")]
    [InlineData("https://[fe80::1%25eth0]/*")]
    [InlineData("https://dash.example.test/**")]
    [InlineData("javascript:alert(1)")]
    public void Invalid_registration_cannot_grant_redirect_or_cors_access(string value)
    {
        Assert.False(RedirectUriPolicy.IsValidRegistration(value));
        Assert.False(RedirectUriPolicy.IsAllowed("https://dash.example.test/path/return", [value]));
        Assert.False(RedirectUriPolicy.IsOriginAllowed("https://dash.example.test", [value]));
    }

    [Fact]
    public void Registered_origins_support_explicit_ports_ipv6_and_international_names()
    {
        Assert.True(RedirectUriPolicy.IsOriginAllowed("http://dash.example.test", [Wildcard]));
        Assert.True(RedirectUriPolicy.IsOriginAllowed("https://xn--bcher-kva.example", ["https://bücher.example/return"]));
        Assert.True(RedirectUriPolicy.IsAllowed("https://[::1]:8443/a", ["https://[::1]:8443/*"]));
        Assert.False(RedirectUriPolicy.IsAllowed("https://[::1]/a", ["https://[::1]:8443/*"]));
    }

    [Fact]
    public void Wildcard_never_replaces_the_concrete_redirect_bound_to_an_authorization_code()
    {
        var grant = new OAuthAuthorizationCode
        {
            ClientId = "client", UserId = "member", SecurityStamp = "stamp", Scope = "openid",
            RedirectUri = "http://dash.example.test/one?tenant=a", CodeChallenge = "", CodeChallengeMethod = ""
        };
        const string other = "http://dash.example.test/two";
        Assert.True(RedirectUriPolicy.IsAllowed(grant.RedirectUri, [Wildcard]));
        Assert.True(RedirectUriPolicy.IsAllowed(other, [Wildcard]));
        Assert.True(OAuthCodeRules.ValidateBindings(grant, "client", grant.RedirectUri, null, null));
        Assert.False(OAuthCodeRules.ValidateBindings(grant, "client", other, null, null));
    }
}
