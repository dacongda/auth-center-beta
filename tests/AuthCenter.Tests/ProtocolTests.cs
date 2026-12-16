using AuthCenter.Controllers;
using AuthCenter.Data;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using AuthCenter.Models;
using AuthCenter.Providers.IdProvider;
using AuthCenter.Utils;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Response;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using StackExchange.Redis;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xunit;

namespace AuthCenter.Tests;

/// <summary>Offline protocol regressions. All keys are fresh; Redis and HTTP below are in-memory fakes.</summary>
public class ProtocolTests
{
    private const string Issuer = "https://issuer.example.test";
    private const string ClientId = "client-a";
    private const string Redirect = "https://client.example.test/callback";
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    [Theory]
    [InlineData("RS", 256)]
    [InlineData("RS", 384)]
    [InlineData("RS", 512)]
    [InlineData("ES", 256)]
    [InlineData("ES", 384)]
    [InlineData("ES", 512)]
    public void PublicJwksContainsOnlyPublicParametersAndVerifiesIssuedTokens(string algorithm, int shaSize)
    {
        var cert = CreateCert(algorithm, shaSize);
        var user = new User { Id = "alice", Name = "Alice", SecurityStamp = "generation-one" };
        var app = new Application
        {
            ClientId = ClientId, Cert = cert, Scopes = ["email", "profile"],
            AccessExpiredSecond = 300, ExpiredSecond = 600
        };
        var pack = TokenUtil.GenerateCodeToken("code-with-hyphens", cert, user, app, Issuer, "email profile admin", "nonce");
        // Public publication and verification must work even when there is no stored private key at all.
        cert.PriviteKey = null;
        var publicJwk = ProtocolKeys.CreatePublicJwk(cert);
        var allowed = new HashSet<string>(["kid", "use", "alg", "kty", "n", "e", "crv", "x", "y"]);
        Assert.All(publicJwk.Keys, key => Assert.Contains(key, allowed));
        foreach (var secret in new[] { "d", "p", "q", "dp", "dq", "qi", "oth", "k" })
            Assert.False(publicJwk.ContainsKey(secret));
        Assert.Equal(algorithm + shaSize, publicJwk["alg"]);

        foreach (var value in new[] { pack.AccessToken!, pack.IdToken! })
        {
            var jwt = new JwtSecurityToken(value);
            Assert.Equal(publicJwk["kid"], jwt.Header.Kid);
            var principal = new JwtSecurityTokenHandler { MapInboundClaims = false }.ValidateToken(value,
                new TokenValidationParameters
                {
                    ValidateIssuer = true, ValidIssuer = Issuer,
                    ValidateAudience = true, ValidAudience = ClientId,
                    ValidateLifetime = true, ValidateIssuerSigningKey = true,
                    IssuerSigningKey = new JsonWebKey(JsonSerializer.Serialize(publicJwk)), ClockSkew = TimeSpan.Zero
                }, out _);
            Assert.Equal("generation-one", principal.FindFirst("security_stamp")?.Value);
            Assert.Equal("alice", principal.FindFirst("sub")?.Value);
            Assert.DoesNotContain("admin", principal.FindFirst("scope")!.Value.Split(' '));
        }
        Assert.Equal("alice", TokenUtil.ValidateToken(pack.AccessToken!, app, Issuer).FindFirst("sub")?.Value);
        Assert.ThrowsAny<SecurityTokenException>(() => TokenUtil.ValidateToken(pack.AccessToken!, app, Issuer + "/other"));
    }

    [Fact]
    public void PkceSupportsRfc7636S256PlainAndConfidentialClientWithoutPkce()
    {
        Assert.True(OAuthCodeRules.ValidatePkce(Challenge, "S256", Verifier));
        Assert.True(OAuthCodeRules.ValidatePkce(Verifier, "plain", Verifier));
        Assert.True(OAuthCodeRules.ValidatePkce(Verifier, "", Verifier));
        Assert.True(OAuthCodeRules.ValidatePkce("", "", null));
        Assert.False(OAuthCodeRules.ValidatePkce(Challenge, "S256", null));
        Assert.False(OAuthCodeRules.ValidatePkce(Challenge, "S256", new string('a', 43)));
        Assert.False(OAuthCodeRules.ValidatePkce(Challenge, "plain", Verifier));
        Assert.False(OAuthCodeRules.ValidatePkce(Challenge, "S256", "short"));
        Assert.False(OAuthCodeRules.ValidatePkce(Challenge, "s256", Verifier));
        Assert.False(OAuthCodeRules.ValidatePkce("", "S256", Verifier));
        Assert.False(OAuthCodeRules.ValidatePkce("", "", Verifier));
        Assert.False(OAuthCodeRules.ValidatePkceChallenge(new string('a', 129), "plain"));
        Assert.False(OAuthCodeRules.ValidatePkceChallenge(new string('a', 42) + "+", "S256"));
    }

    [Fact]
    public void AuthorizationGrantBindsClientCompleteRedirectScopeUserAndGeneration()
    {
        var grant = Grant();
        var serialized = JsonSerializer.Serialize(grant);
        Assert.DoesNotContain("\"User\"", serialized);
        var parsed = JsonSerializer.Deserialize<OAuthAuthorizationCode>(serialized)!;
        Assert.True(OAuthCodeRules.ValidateBindings(parsed, ClientId, Redirect, null, Verifier));
        Assert.True(OAuthCodeRules.ValidateBindings(parsed, ClientId, Redirect, "profile email", Verifier));
        Assert.False(OAuthCodeRules.ValidateBindings(parsed, "client-b", Redirect, null, Verifier));
        Assert.False(OAuthCodeRules.ValidateBindings(parsed, ClientId, Redirect + "/extra", null, Verifier));
        Assert.False(OAuthCodeRules.ValidateBindings(parsed, ClientId, Redirect.Replace("https:", "http:"), null, Verifier));
        Assert.False(OAuthCodeRules.ValidateBindings(parsed, ClientId, Redirect, "email profile admin", Verifier));
        Assert.False(OAuthCodeRules.ValidateBindings(parsed, ClientId, Redirect, "email", Verifier));
        var user = new User { Id = "alice", Name = "Alice", SecurityStamp = "generation-one" };
        Assert.True(OAuthCodeRules.ValidateSubject(parsed, user));
        user.SecurityStamp = "new-account-or-rotated-generation";
        Assert.False(OAuthCodeRules.ValidateSubject(parsed, user));
        user.SecurityStamp = parsed.SecurityStamp;
        user.IsForbidden = true;
        Assert.False(OAuthCodeRules.ValidateSubject(parsed, user));
        Assert.False(OAuthCodeRules.ValidateSubject(parsed, null));
    }

    [Fact]
    public void TokenEndpointExplicitlyBindsStandardFormParameters()
    {
        var parameters = typeof(OAuthController).GetMethod(nameof(OAuthController.Token))!.GetParameters();
        Assert.All(parameters, p => Assert.NotNull(p.GetCustomAttribute<FromFormAttribute>()));
        var names = parameters.Select(p => p.GetCustomAttribute<FromFormAttribute>()!.Name ?? p.Name).ToArray();
        Assert.Contains("code_verifier", names);
        Assert.Contains("grant_type", names);
        Assert.Contains("redirect_uri", names);
        Assert.Contains("scope", names);
        Assert.Equal("code-with-hyphens", TokenUtil.GetTokenId("code-with-hyphens-access_token", "access_token"));
        Assert.Null(TokenUtil.GetTokenId("code-id_token", "access_token"));
        Assert.Null(TokenUtil.GetTokenId("code", ""));
    }

    [Theory]
    [InlineData("client")]
    [InlineData("redirect")]
    [InlineData("scope")]
    [InlineData("verifier")]
    public async Task CodeEndpointRejectsBindingErrorsBeforeAnyDatabaseQuery(string mismatch)
    {
        using var context = new AuthCenterDbContext(new DbContextOptionsBuilder<AuthCenterDbContext>().Options);
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var (database, fake) = FakeDatabase();
        await cache.SetStringAsync("Login:OAuth:Code:grant", JsonSerializer.Serialize(Grant()));
        var controller = new OAuthController(cache, context, new ConfigurationBuilder().Build(), database)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        controller.Request.ContentType = "application/x-www-form-urlencoded";
        controller.HttpContext.Items["application"] = new Application
        {
            ClientId = mismatch == "client" ? "client-b" : ClientId, Cert = CreateCert("RS", 256),
            Scopes = ["email", "profile"], ExpiredSecond = 600, AccessExpiredSecond = 300
        };
        var result = Assert.IsType<JsonResult>(await controller.Token("grant", "authorization_code",
            mismatch == "redirect" ? Redirect + "/other" : Redirect,
            mismatch == "verifier" ? new string('a', 43) : Verifier,
            mismatch == "scope" ? "email profile admin" : null, null));
        Assert.Equal("invalid_grant", JsonSerializer.SerializeToElement(result.Value).GetProperty("error").GetString());
        Assert.Equal(StatusCodes.Status400BadRequest, controller.Response.StatusCode);
        Assert.Empty(fake.Scripts); // Failed bindings must not burn somebody else's code.
    }

    [Fact]
    public async Task MalformedIntrospectionAndCasWrongTicketTypeReturnProtocolFailuresWithoutDatabaseAccess()
    {
        using var context = new AuthCenterDbContext(new DbContextOptionsBuilder<AuthCenterDbContext>().Options);
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var (database, fake) = FakeDatabase();
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ServerStrings:FrontEndUrl"] = Issuer
        }).Build();
        var oauth = new OAuthController(cache, context, configuration, database)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        oauth.HttpContext.Items["application"] = new Application { ClientId = ClientId, Cert = CreateCert("RS", 256) };
        var introspection = Assert.IsType<JsonResult>(await oauth.Introspection("not-a-jwt", "access_token"));
        Assert.False(JsonSerializer.SerializeToElement(introspection.Value).GetProperty("active").GetBoolean());

        var cas = new CasController(context, cache, configuration, database)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        cas.Request.Path = "/Cas/root/client-a/serviceValidate";
        cas.Request.QueryString = new QueryString("?ticket=PT-proxy&service=https%3A%2F%2Fclient.example.test%2Fcallback&format=json");
        var failure = Assert.IsType<ContentResult>(await cas.CasServiceValidate("root", ClientId));
        using var body = JsonDocument.Parse(failure.Content!);
        Assert.Equal("INVALID_TICKET", body.RootElement.GetProperty("AuthenticationFailure").GetProperty("Code").GetString());
        Assert.Empty(fake.Scripts);
    }

    [Fact]
    public async Task ConditionalGrantConsumptionHasOnlyOneWinnerAndUsesRedisCacheHashNamespace()
    {
        var (database, fake) = FakeDatabase();
        const string key = "Login:OAuth:Code:one-code";
        fake.Set(key, "bound-grant");
        Assert.False(await AtomicCache.RemoveStringIfEqualsAsync(database, key, "different-grant"));
        var results = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(
            () => AtomicCache.RemoveStringIfEqualsAsync(database, key, "bound-grant"))));
        Assert.Equal(1, results.Count(success => success));
        Assert.All(fake.AddressedKeys, physical => Assert.Equal("HuiPass" + key, physical));
        fake.Set("Login:CAS:ST:ST-once", "测试UTF8");
        Assert.Equal("测试UTF8", await AtomicCache.ConsumeStringAsync(database, "Login:CAS:ST:ST-once"));
        Assert.Null(await AtomicCache.ConsumeStringAsync(database, "Login:CAS:ST:ST-once"));
        // This checks the helper contract with an atomic fake, not Redis Lua execution/integration.
        Assert.All(fake.Scripts, script => Assert.Contains("'HGET'", script));
        Assert.All(fake.Scripts, script => Assert.Contains("'data'", script));
    }

    [Fact]
    public void CasProxyGrantRoundTripsAsObjectAndProxyTicketsUseSeparateNamespaceAndCorrectChain()
    {
        var response = new ServiceResponse
        {
            AuthenticationSuccess = new ServiceResponse.CasAuthenticationSuccess
            {
                User = "alice", ProxyGrantingTicket = "PGTIOU-old", Proxies = ["https://older.example.test/proxy"],
                CasAttributes = new ServiceResponse.CasAttributes { UserAttributes = new User { Id = "alice", Name = "Alice" } }
            }
        };
        var st = new CasServiceTicket("ST-original", ClientId, "root", Redirect, "generation-one", response);
        var pgt = CasTicketRules.CreateProxyGrantingTicket(st, "PGT-one", "https://proxy.example.test/callback");
        var stored = JsonSerializer.Deserialize<CasProxyGrantingTicket>(JsonSerializer.Serialize(pgt))!;
        Assert.Equal("alice", stored.CasToken.AuthenticationSuccess!.User);
        Assert.Null(stored.CasToken.AuthenticationSuccess.ProxyGrantingTicket);
        var pt = CasTicketRules.CreateProxyTicket(stored, "PT-one", "https://client.example.test/target");
        Assert.Equal("Login:CAS:PT:PT-one", CasTicketRules.GetValidationKey(pt.Ticket, true));
        Assert.Null(CasTicketRules.GetValidationKey(pt.Ticket, false));
        Assert.Null(CasTicketRules.GetValidationKey("PGT-one", true));
        Assert.Null(CasTicketRules.GetValidationKey("ST-one:bad", true));
        Assert.Equal(new[] { "https://proxy.example.test/callback", "https://older.example.test/proxy" },
            pt.CasToken.AuthenticationSuccess!.Proxies);
        Assert.Single(stored.CasToken.AuthenticationSuccess.Proxies!);
        Assert.Equal("PGTIOU-old", st.CasToken.AuthenticationSuccess!.ProxyGrantingTicket);
        Assert.True(CasTicketRules.ValidateBinding(pt.AsServiceTicket(), pt.Ticket, ClientId, "root", pt.Service));
        Assert.False(CasTicketRules.ValidateBinding(pt.AsServiceTicket(), pt.Ticket, "client-b", "root", pt.Service));
        Assert.False(CasTicketRules.ValidateBinding(pt.AsServiceTicket(), pt.Ticket, ClientId, "other", pt.Service));
        Assert.False(CasTicketRules.ValidateBinding(pt.AsServiceTicket(), pt.Ticket, ClientId, "root", Redirect));
    }

    [Fact]
    public async Task OidcActuallyUsesDownloadedJwksAndValidatedSubjectAndConsumesState()
    {
        var cert = CreateCert("RS", 256);
        var token = ExternalToken(cert);
        var handler = OidcHttp(cert);
        var (provider, _, fake, database) = await BoundOidc(handler);
        var result = await provider.getUserInfo(token, "state", "request");
        Assert.Equal("alice", result.Id);
        Assert.Equal("Alice", result.Name);
        Assert.Contains("/jwks", handler.Paths);
        Assert.Equal(2, handler.Paths.Count);
        Assert.False(await AtomicCache.RemoveStringIfEqualsAsync(database, "Bind:OAuth:request", "anything"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => provider.getUserInfo(token, "state", "request"));
        Assert.NotEmpty(fake.Scripts);
    }

    [Theory]
    [InlineData("audience")]
    [InlineData("issuer")]
    [InlineData("expired")]
    [InlineData("nonce")]
    [InlineData("signature")]
    public async Task OidcNeverReturnsClaimsWhenValidationResultIsInvalid(string failure)
    {
        var published = CreateCert("RS", 256);
        var signer = failure == "signature" ? CreateCert("RS", 256) : published;
        var token = ExternalToken(signer,
            audience: failure == "audience" ? "different-client" : ClientId,
            issuer: failure == "issuer" ? "https://wrong-issuer.example.test" : Issuer,
            nonce: failure == "nonce" ? "wrong-nonce" : "nonce",
            expired: failure == "expired");
        var (provider, _, _, _) = await BoundOidc(OidcHttp(published));
        await Assert.ThrowsAnyAsync<SecurityTokenException>(() => provider.getUserInfo(token, "state", "request"));
    }

    [Fact]
    public async Task OidcRejectsStateMismatchBeforeAnyHttpAndRejectsFailedJwksHttpResponse()
    {
        var cert = CreateCert("RS", 256);
        var handler = OidcHttp(cert);
        var (provider, _, _, _) = await BoundOidc(handler);
        await Assert.ThrowsAsync<InvalidOperationException>(() => provider.getUserInfo(ExternalToken(cert), "bad-state", "request"));
        Assert.Empty(handler.Paths);
        var failedHandler = OidcHttp(cert, failJwks: true);
        var (failed, _, _, _) = await BoundOidc(failedHandler);
        await Assert.ThrowsAsync<HttpRequestException>(() => failed.getUserInfo(ExternalToken(cert), "state", "request"));
    }

    [Fact]
    public async Task OidcRefreshesDownloadedJwksOnceForUnknownKid()
    {
        var oldCert = CreateCert("RS", 256);
        var newCert = CreateCert("RS", 256);
        var jwksReads = 0;
        var handler = new OfflineHttp(request => request.RequestUri!.AbsolutePath switch
        {
            "/discovery" => JsonResponse(new { issuer = Issuer, jwks_uri = Issuer + "/jwks" }),
            "/jwks" => JsonResponse(new { keys = new[] { ProtocolKeys.CreatePublicJwk(++jwksReads == 1 ? oldCert : newCert) } }),
            _ => throw new InvalidOperationException("Unexpected offline HTTP request")
        });
        var (provider, _, _, _) = await BoundOidc(handler);
        Assert.Equal("alice", (await provider.getUserInfo(ExternalToken(newCert), "state", "request")).Id);
        Assert.Equal(2, jwksReads);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OidcCodeFlowPostsPkceFormAndRequiresMatchingUserInfoSubject(bool wrongSubject)
    {
        var cert = CreateCert("RS", 256);
        var token = ExternalToken(cert);
        var handler = new OfflineHttp(request => request.RequestUri!.AbsolutePath switch
        {
            "/token" => JsonResponse(new { id_token = token, access_token = "external-access", token_type = "Bearer" }),
            "/discovery" => JsonResponse(new { issuer = Issuer, jwks_uri = Issuer + "/jwks" }),
            "/jwks" => JsonResponse(new { keys = new[] { ProtocolKeys.CreatePublicJwk(cert) } }),
            "/userinfo" when request.Headers.Authorization?.ToString() == "Bearer external-access"
                => JsonResponse(new { sub = wrongSubject ? "mallory" : "alice", name = "UserInfo Alice" }),
            _ => throw new InvalidOperationException("Unexpected offline HTTP request")
        });
        var (provider, _, _, _) = await BoundOidc(handler, "code", true);
        if (wrongSubject)
            await Assert.ThrowsAsync<SecurityTokenValidationException>(() => provider.getUserInfo("external-code", "state", "request"));
        else
        {
            var info = await provider.getUserInfo("external-code", "state", "request");
            Assert.Equal("alice", info.Id);
            Assert.Equal("UserInfo Alice", info.Name);
        }
        Assert.Contains("grant_type=authorization_code", handler.Bodies[0]);
        Assert.Contains("code_verifier=" + Verifier, handler.Bodies[0]);
        Assert.Contains("code=external-code", handler.Bodies[0]);
        Assert.Equal(new[] { "/token", "/discovery", "/jwks", "/userinfo" }, handler.Paths);
    }

    private static OAuthAuthorizationCode Grant() => new()
    {
        ClientId = ClientId, RedirectUri = Redirect, Scope = "email profile", Nonce = "nonce",
        CodeChallenge = Challenge, CodeChallengeMethod = "S256", UserId = "alice", SecurityStamp = "generation-one"
    };

    private static Cert CreateCert(string algorithm, int shaSize)
    {
        AsymmetricAlgorithm key = algorithm == "RS" ? RSA.Create(2048)
            : ECDsa.Create(shaSize switch { 256 => ECCurve.NamedCurves.nistP256, 384 => ECCurve.NamedCurves.nistP384, _ => ECCurve.NamedCurves.nistP521 });
        using (key)
        {
            var request = key is RSA rsa
                ? new CertificateRequest("CN=offline-protocol-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                : new CertificateRequest("CN=offline-protocol-test", (ECDsa)key, HashAlgorithmName.SHA256);
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
            return new Cert
            {
                Name = "offline-" + Guid.NewGuid().ToString("N"), Type = "jwk", BitSize = key.KeySize,
                CryptoAlgorithm = algorithm, CryptoSHASize = shaSize,
                Certificate = Convert.ToBase64String(certificate.Export(X509ContentType.Cert)),
                PriviteKey = Convert.ToBase64String(key.ExportPkcs8PrivateKey())
            };
        }
    }

    private static string ExternalToken(Cert cert, string audience = ClientId, string issuer = Issuer,
        string nonce = "nonce", bool expired = false)
    {
        var token = new JwtSecurityToken(issuer, audience,
            [new Claim("sub", "alice"), new Claim("name", "Alice"), new Claim("nonce", nonce)],
            DateTime.UtcNow.AddMinutes(-10), DateTime.UtcNow.AddMinutes(expired ? -1 : 5),
            new SigningCredentials(ProtocolKeys.CreateSigningKey(cert), "RS256"));
        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private static OfflineHttp OidcHttp(Cert cert, bool failJwks = false) => new(request => request.RequestUri!.AbsolutePath switch
    {
        "/discovery" => JsonResponse(new { issuer = Issuer, jwks_uri = Issuer + "/jwks" }),
        "/jwks" => failJwks ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            : JsonResponse(new { keys = new[] { ProtocolKeys.CreatePublicJwk(cert) } }),
        _ => throw new InvalidOperationException("Unexpected offline HTTP request")
    });

    private static async Task<(OIDC Provider, IDistributedCache Cache, InMemoryRedis Fake, IDatabase Database)> BoundOidc(
        OfflineHttp handler, string tokenType = "id_token", bool useUserEndpoint = false)
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var (database, fake) = FakeDatabase();
        var json = JsonSerializer.Serialize(new OidcAuthorizationState
        {
            ClientId = ClientId, RedirectUri = Redirect, State = "state", Nonce = "nonce", CodeVerifier = Verifier
        });
        await cache.SetStringAsync("Bind:OAuth:request", json);
        fake.Set("Bind:OAuth:request", json);
        return (new OIDC(ClientId, "secret", useUserEndpoint, Issuer + "/token", Issuer + "/userinfo", "", "",
            tokenType, Redirect, new UserInfoMap(), cache, configurationEndpoint: Issuer + "/discovery",
            httpClient: new HttpClient(handler), database: database), cache, fake, database);
    }

    private static HttpResponseMessage JsonResponse(object value) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json")
    };

    internal static (IDatabase Database, InMemoryRedis Fake) FakeDatabase()
    {
        var database = DispatchProxy.Create<IDatabase, InMemoryRedis>();
        return (database, (InMemoryRedis)(object)database);
    }

    private sealed class OfflineHttp(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<string> Paths { get; } = [];
        public List<string> Bodies { get; } = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Paths.Add(request.RequestUri!.AbsolutePath);
            Bodies.Add(request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken));
            return respond(request);
        }
    }

    // Only login failure counter cleanup and the two atomic cache operations, not a real Redis instance.
    public class InMemoryRedis : DispatchProxy
    {
        private readonly object _gate = new();
        private readonly Dictionary<string, byte[]> _data = new();
        public List<string> AddressedKeys { get; } = [];
        public List<string> Scripts { get; } = [];
        public void Set(string logicalKey, string value)
        {
            lock (_gate) _data[AtomicCache.InstancePrefix + logicalKey] = Encoding.UTF8.GetBytes(value);
        }
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod?.Name == nameof(IDatabase.KeyDeleteAsync) && args?[0] is RedisKey key)
            {
                lock (_gate) return Task.FromResult(_data.Remove(key.ToString()));
            }
            if (targetMethod?.Name != "ScriptEvaluateAsync" || args?[0] is not string script)
                throw new NotSupportedException("Only offline atomic-cache scripts are supported");
            var physicalKey = ((RedisKey[])args[1]!)[0].ToString();
            var values = args.Length > 2 ? args[2] as RedisValue[] : null;
            lock (_gate)
            {
                AddressedKeys.Add(physicalKey);
                Scripts.Add(script);
                _data.TryGetValue(physicalKey, out var bytes);
                if (script.Contains("ARGV[1]", StringComparison.Ordinal))
                {
                    var expected = (byte[])values![0]!;
                    var removed = bytes is not null && bytes.SequenceEqual(expected) && _data.Remove(physicalKey);
                    return Task.FromResult(RedisResult.Create((RedisValue)(removed ? 1L : 0L)));
                }
                _data.Remove(physicalKey);
                return Task.FromResult(RedisResult.Create(bytes is null ? RedisValue.Null : (RedisValue)bytes));
            }
        }
    }
}
