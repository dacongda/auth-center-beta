using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace AuthCenter.Handler;

/// <summary>Server-to-server app authentication for payment APIs; never uses console cookies.</summary>
public sealed class PaymentAppAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder,
    AuthCenterDbContext db) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "PaymentApp";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var header = Request.Headers.Authorization.ToString();
        if (string.IsNullOrWhiteSpace(header)) return AuthenticateResult.NoResult();
        if (!AuthenticationHeaderValue.TryParse(header, out var value)
            || !"Basic".Equals(value.Scheme, StringComparison.OrdinalIgnoreCase)) return AuthenticateResult.Fail("invalid_client");
        string[] credentials;
        try { credentials = Encoding.UTF8.GetString(Convert.FromBase64String(value.Parameter ?? "")).Split(':', 2); }
        catch (FormatException) { return AuthenticateResult.Fail("invalid_client"); }
        if (credentials.Length != 2 || string.IsNullOrEmpty(credentials[0]) || string.IsNullOrEmpty(credentials[1]))
            return AuthenticateResult.Fail("invalid_client");
        var app = await db.Application.AsNoTracking().SingleOrDefaultAsync(a => a.ClientId == credentials[0]);
        if (app == null || !SecretEquals(app.ClientSecret, credentials[1])) return AuthenticateResult.Fail("invalid_client");
        var identity = new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.Name, app.ClientId ?? ""),
            new Claim(ClaimTypes.Role, "app")
        }, SchemeName);
        Context.Items["application"] = app;
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }

    private static bool SecretEquals(string? expected, string provided)
    {
        var left = SHA256.HashData(Encoding.UTF8.GetBytes(expected ?? ""));
        var right = SHA256.HashData(Encoding.UTF8.GetBytes(provided));
        return CryptographicOperations.FixedTimeEquals(left, right);
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.ContentType = "application/json";
        return Response.WriteAsync(JsonSerializer.Serialize(new { error = "invalid_client" }));
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
}
