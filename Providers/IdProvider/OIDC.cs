using AuthCenter.Models;
using AuthCenter.ViewModels;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json.Linq;
using AuthCenter.Utils;
using StackExchange.Redis;
using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuthCenter.Providers.IdProvider;

public class OIDC(string clientId, string clientSecret, bool useUserEndpoint,
    string tokenEndpoint, string userInfoEndpoint, string jwksEndpoint, string jwks,
    string tokenType, string redirectUri, UserInfoMap userInfoMap, IDistributedCache cache,
    string? configurationEndpoint = null, HttpClient? httpClient = null, IDatabase? database = null) : IIdProvider
{
    private static readonly HttpClient SharedHttpClient = new();
    private readonly HttpClient _httpClient = httpClient ?? SharedHttpClient;
    private readonly string _clientId = clientId;
    private readonly string _clientSecret = clientSecret;
    private readonly string _tokenType = tokenType;
    private readonly string _tokenEndpoint = tokenEndpoint;
    private readonly string _jwksEndpoint = jwksEndpoint ?? string.Empty;
    private readonly string _jwks = jwks ?? string.Empty;
    private readonly string _userInfoEndpoint = userInfoEndpoint;
    private readonly bool _useUserEndpoint = useUserEndpoint;
    private readonly string _redirectUri = redirectUri;
    private readonly UserInfoMap _userInfoMap = userInfoMap ?? new UserInfoMap();
    private readonly IDistributedCache _cache = cache;
    private readonly string? _configurationEndpoint = configurationEndpoint;

    public class TokenResponse
    {
        public string AccessToken { get; set; } = string.Empty;
        public string IdToken { get; set; } = string.Empty;
        public string TokenType { get; set; } = "Bearer";
    }

    public async Task<UserInfo> getUserInfo(string code, string? state, string? tempId)
    {
        var binding = await ConsumeAuthorizationStateAsync(state, tempId);
        if (_tokenType == "id_token")
            return MapUser(await ValidateIdTokenAsync(code, binding.Nonce));

        return await GetUserInfoByCodeAsync(code, binding);
    }

    private async Task<OidcAuthorizationState> ConsumeAuthorizationStateAsync(string? state, string? tempId)
    {
        if (string.IsNullOrWhiteSpace(tempId) || string.IsNullOrEmpty(state))
            throw new InvalidOperationException("OIDC state and tempId are required");

        var key = $"Bind:OAuth:{tempId}";
        var json = await _cache.GetStringAsync(key);
        OidcAuthorizationState? binding;
        try
        {
            binding = json is null ? null : JsonSerializer.Deserialize<OidcAuthorizationState>(json);
        }
        catch (JsonException)
        {
            throw new InvalidOperationException("OIDC request binding is invalid or expired");
        }
        if (binding is null || string.IsNullOrEmpty(binding.Nonce) || string.IsNullOrEmpty(binding.CodeVerifier)
            || !FixedEquals(binding.State, state) || binding.ClientId != _clientId || binding.RedirectUri != _redirectUri)
            throw new InvalidOperationException("OIDC request binding is invalid or expired");

        if (database is null || !await AtomicCache.RemoveStringIfEqualsAsync(database, key, json!))
            throw new InvalidOperationException("OIDC request binding is invalid, expired or already consumed");
        return binding;
    }

    private async Task<JObject> ValidateIdTokenAsync(string idToken, string expectedNonce)
    {
        // The issuer comes from explicitly configured discovery metadata, NEVER from an unvalidated JWT
        // or the local callback URI. Existing configurations without discovery must be corrected first.
        if (string.IsNullOrWhiteSpace(_configurationEndpoint))
            throw new InvalidOperationException("OIDC discovery configuration URL is required to validate the issuer");

        var metadataJson = await ReadDocumentAsync(_configurationEndpoint, "Metadata", false);
        var metadata = JObject.Parse(metadataJson);
        var issuer = metadata.Value<string>("issuer");
        if (string.IsNullOrWhiteSpace(issuer) || !IsHttpsUri(issuer))
            throw new InvalidOperationException("OIDC discovery issuer is invalid");

        var endpoint = string.IsNullOrWhiteSpace(_jwksEndpoint) ? metadata.Value<string>("jwks_uri") : _jwksEndpoint;
        var jwkString = string.IsNullOrWhiteSpace(_jwks)
            ? await ReadDocumentAsync(endpoint ?? string.Empty, "JWKS", false)
            : _jwks;

        var jwt = new JwtSecurityToken(idToken);
        var keys = ReadSigningKeys(jwkString, jwt.Header.Kid);
        if (keys.Count == 0 && string.IsNullOrWhiteSpace(_jwks))
        {
            // A new kid is the normal rotation signal; refresh once, without trusting token-provided URLs.
            jwkString = await ReadDocumentAsync(endpoint ?? string.Empty, "JWKS", true);
            keys = ReadSigningKeys(jwkString, jwt.Header.Kid);
        }
        if (keys.Count == 0) throw new SecurityTokenSignatureKeyNotFoundException("OIDC signing key not found");

        var parameters = new TokenValidationParameters
        {
            ValidateLifetime = true,
            RequireExpirationTime = true,
            RequireSignedTokens = true,
            ValidateAudience = true,
            ValidateIssuer = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = issuer,
            ValidAudience = _clientId,
            IssuerSigningKeys = keys,
            ValidAlgorithms = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"],
            ClockSkew = TimeSpan.Zero
        };
        var result = await new JwtSecurityTokenHandler { MapInboundClaims = false }.ValidateTokenAsync(idToken, parameters);
        // ValidateTokenAsync reports failures in the result; it does not necessarily throw.
        if (!result.IsValid || result.Claims is null)
            throw new SecurityTokenValidationException("id_token validation failed", result.Exception);

        var claims = JObject.FromObject(result.Claims);
        var nonce = claims.Value<string>("nonce");
        var subject = claims.Value<string>("sub");
        var azp = claims.Value<string>("azp");
        if (string.IsNullOrEmpty(subject) || string.IsNullOrEmpty(nonce) || !FixedEquals(nonce, expectedNonce)
            || (jwt.Audiences.Count() > 1 && string.IsNullOrEmpty(azp))
            || (azp is not null && azp != _clientId))
            throw new SecurityTokenValidationException("id_token subject, nonce or authorized party is invalid");
        return claims;
    }

    private static List<SecurityKey> ReadSigningKeys(string jwks, string? kid)
    {
        return JsonWebKeySet.Create(jwks).Keys
            .Where(key => key.Kty is "RSA" or "EC"
                && (string.IsNullOrEmpty(key.Use) || key.Use == "sig")
                && (key.KeyOps.Count == 0 || key.KeyOps.Contains("verify"))
                && (string.IsNullOrEmpty(kid) || key.Kid == kid))
            .Cast<SecurityKey>().ToList();
    }

    private async Task<string> ReadDocumentAsync(string endpoint, string kind, bool forceRefresh)
    {
        if (!IsHttpsUri(endpoint)) throw new InvalidOperationException($"OIDC {kind} endpoint must be HTTPS");
        var key = $"OIDC:{kind}:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(endpoint)))}";
        if (!forceRefresh)
        {
            var cached = await _cache.GetStringAsync(key);
            if (!string.IsNullOrEmpty(cached)) return cached;
        }
        using var response = await _httpClient.GetAsync(endpoint);
        response.EnsureSuccessStatusCode();
        var content = await response.Content.ReadAsStringAsync();
        using var parsed = JsonDocument.Parse(content);
        await _cache.SetStringAsync(key, content, new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5)
        });
        return content;
    }

    private async Task<UserInfo> GetUserInfoByCodeAsync(string code, OidcAuthorizationState binding)
    {
        if (!IsHttpsUri(_tokenEndpoint)) throw new InvalidOperationException("OIDC token endpoint must be HTTPS");
        using var request = new HttpRequestMessage(HttpMethod.Post, _tokenEndpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["redirect_uri"] = _redirectUri,
                ["client_id"] = _clientId,
                ["client_secret"] = _clientSecret,
                ["code_verifier"] = binding.CodeVerifier
            })
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await _httpClient.SendAsync(request);
        response.EnsureSuccessStatusCode();
        var tokenResponse = JsonSerializer.Deserialize<TokenResponse>(await response.Content.ReadAsStringAsync(),
            new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower });
        if (tokenResponse is null || string.IsNullOrWhiteSpace(tokenResponse.IdToken))
            throw new InvalidOperationException("OIDC token response has no id_token");

        var idClaims = await ValidateIdTokenAsync(tokenResponse.IdToken, binding.Nonce);
        if (!_useUserEndpoint) return MapUser(idClaims);
        if (string.IsNullOrWhiteSpace(tokenResponse.AccessToken) || !IsHttpsUri(_userInfoEndpoint)
            || !string.Equals(tokenResponse.TokenType, "Bearer", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("OIDC UserInfo request configuration is invalid");

        using var infoRequest = new HttpRequestMessage(HttpMethod.Get, _userInfoEndpoint);
        infoRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokenResponse.AccessToken);
        using var infoResponse = await _httpClient.SendAsync(infoRequest);
        infoResponse.EnsureSuccessStatusCode();
        var infoRoot = JObject.Parse(await infoResponse.Content.ReadAsStringAsync());
        if (infoRoot.Value<string>("sub") != idClaims.Value<string>("sub"))
            throw new SecurityTokenValidationException("OIDC UserInfo subject does not match id_token");
        return MapUser(infoRoot);
    }

    private UserInfo MapUser(JObject root)
    {
        string Read(string? path, string fallback) =>
            root.SelectToken(string.IsNullOrWhiteSpace(path) ? fallback : path.TrimStart('.'))?.Value<string>() ?? string.Empty;
        return new UserInfo
        {
            Id = Read(_userInfoMap.Id, "sub"),
            Name = Read(_userInfoMap.Name, "name"),
            PreferredName = Read(_userInfoMap.PreferredName, "preferred_username"),
            Email = Read(_userInfoMap.Email, "email"),
            Phone = Read(_userInfoMap.Phone, "phone_number")
        };
    }

    private static bool IsHttpsUri(string endpoint) => Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)
        && uri.Scheme == Uri.UriSchemeHttps && string.IsNullOrEmpty(uri.UserInfo) && string.IsNullOrEmpty(uri.Fragment);

    private static bool FixedEquals(string left, string right) => CryptographicOperations.FixedTimeEquals(
        Encoding.UTF8.GetBytes(left), Encoding.UTF8.GetBytes(right));
}
