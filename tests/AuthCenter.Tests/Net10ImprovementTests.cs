using AuthCenter.HostServices;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.Utils;
using AuthCenter.ViewModels.Request;
using MailKit.Security;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using StackExchange.Redis;
using System.IdentityModel.Tokens.Jwt;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Xunit;

namespace AuthCenter.Tests;

public sealed class Net10ImprovementTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Update_fields_distinguish_omission_null_and_whitespace_with_both_serializers(bool newtonsoft)
    {
        var omitted = Deserialize<UpdateUserRequest>("{}", newtonsoft);
        Assert.False(omitted.EmailProvided);
        Assert.False(omitted.PhoneProvided);
        Assert.False(omitted.GroupIdProvided);
        Assert.Null(omitted.Email);
        Assert.Null(omitted.Phone);
        Assert.Null(omitted.GroupId);
        foreach (var name in new[] { "Email", "Phone", "GroupId" })
        {
            var single = Deserialize<UpdateUserRequest>("{\"" + name + "\":null}", newtonsoft);
            Assert.Equal(name == "Email", single.EmailProvided);
            Assert.Equal(name == "Phone", single.PhoneProvided);
            Assert.Equal(name == "GroupId", single.GroupIdProvided);
        }

        foreach (var json in new[]
        {
            "{\"Email\":null,\"Phone\":null,\"GroupId\":null}",
            "{\"Email\":\"  \",\"Phone\":\"\\t \",\"GroupId\":null}",
            "{\"Email\":\"\",\"Phone\":\"\",\"GroupId\":null}"
        })
        {
            var cleared = Deserialize<UpdateUserRequest>(json, newtonsoft);
            Assert.True(cleared.EmailProvided);
            Assert.True(cleared.PhoneProvided);
            Assert.True(cleared.GroupIdProvided);
            Assert.Null(cleared.Email);
            Assert.Null(cleared.Phone);
            Assert.Null(cleared.GroupId);
        }

        var provided = Deserialize<UpdateUserRequest>("{\"Email\":\" alice@example.test \",\"Phone\":\" +1234567890 \",\"GroupId\":0}", newtonsoft);
        Assert.Equal("alice@example.test", provided.Email);
        Assert.Equal("+1234567890", provided.Phone);
        Assert.Equal(0, provided.GroupId);
        Assert.True(provided.EmailProvided && provided.PhoneProvided && provided.GroupIdProvided);
        provided.Email = null;
        provided.Phone = "  ";
        provided.GroupId = null;
        Assert.True(provided.EmailProvided && provided.PhoneProvided && provided.GroupIdProvided);
        Assert.Null(provided.Email);
        Assert.Null(provided.Phone);
        Assert.Null(provided.GroupId);

        var forged = Deserialize<UpdateUserRequest>("{\"EmailProvided\":true,\"PhoneProvided\":true,\"GroupIdProvided\":true}", newtonsoft);
        Assert.False(forged.EmailProvided || forged.PhoneProvided || forged.GroupIdProvided);
        var serialized = Serialize(provided, newtonsoft);
        Assert.DoesNotContain("EmailProvided", serialized);
        Assert.DoesNotContain("PhoneProvided", serialized);
        Assert.DoesNotContain("GroupIdProvided", serialized);
        using var document = JsonDocument.Parse(serialized);
        Assert.Equal(JsonValueKind.Null, document.RootElement.GetProperty("Email").ValueKind);
        Assert.Equal(JsonValueKind.Null, document.RootElement.GetProperty("Phone").ValueKind);
        Assert.Equal(JsonValueKind.Null, document.RootElement.GetProperty("GroupId").ValueKind);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Create_fields_keep_their_normalization_and_serialization(bool newtonsoft)
    {
        var omitted = Deserialize<CreateUserRequest>("{}", newtonsoft);
        Assert.Null(omitted.Email);
        Assert.Null(omitted.Phone);
        foreach (var json in new[] { "{\"Email\":null,\"Phone\":null}", "{\"Email\":\"  \",\"Phone\":\"\"}" })
        {
            var cleared = Deserialize<CreateUserRequest>(json, newtonsoft);
            Assert.Null(cleared.Email);
            Assert.Null(cleared.Phone);
        }
        var request = Deserialize<CreateUserRequest>("{\"Email\":\" alice@example.test \",\"Phone\":\" +1234567890 \"}", newtonsoft);
        var roundTrip = Deserialize<CreateUserRequest>(Serialize(request, newtonsoft), newtonsoft);
        Assert.Equal("alice@example.test", roundTrip.Email);
        Assert.Equal("+1234567890", roundTrip.Phone);
    }

    [Theory]
    [InlineData(465, false, SecureSocketOptions.Auto)]
    [InlineData(587, false, SecureSocketOptions.Auto)]
    [InlineData(25, false, SecureSocketOptions.Auto)]
    [InlineData(465, true, SecureSocketOptions.SslOnConnect)]
    [InlineData(587, true, SecureSocketOptions.StartTls)]
    [InlineData(25, true, SecureSocketOptions.StartTls)]
    [InlineData(463, true, SecureSocketOptions.StartTls)]
    public void Smtp_options_preserve_legacy_auto_and_use_port_aware_required_encryption(int port, bool enableSsl, SecureSocketOptions expected)
    {
        var method = typeof(EmailUtils).GetMethod("GetSocketOptions", BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.Equal(expected, (SecureSocketOptions)method.Invoke(null, [port, enableSsl])!);
    }

    [Fact]
    public async Task Async_delivery_contracts_accept_optional_cancellation_and_cancel_before_external_work()
    {
        var emailMethod = typeof(EmailUtils).GetMethod(nameof(EmailUtils.SendEmailAsync))!;
        Assert.Equal(typeof(Task<bool>), emailMethod.ReturnType);
        Assert.Equal(9, emailMethod.GetParameters().Length);
        AssertOptionalCancellation(emailMethod);
        AssertOptionalCancellation(typeof(VerificationDeliveryService).GetMethod(nameof(VerificationDeliveryService.SendAsync))!);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        // Empty addresses deliberately fail parsing if pre-cancellation is not checked before any SMTP work.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => EmailUtils.SendEmailAsync("", 0, false, "", "", "", "", "", cancellation.Token));
        var delivery = new VerificationDeliveryService(null!, null!);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => delivery.SendAsync(null!, null!, cancellation.Token));
    }

    [Fact]
    public async Task Cancellation_after_cooldown_reservation_releases_only_its_owner_without_sending_mail()
    {
        using var cancellation = new CancellationTokenSource();
        var database = DispatchProxy.Create<IDatabase, CancellationDatabase>();
        var fake = (CancellationDatabase)(object)database;
        fake.OnReserve = cancellation.Cancel;
        var delivery = new VerificationDeliveryService(null!, database);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => delivery.SendAsync(null!,
            new VerificationCodeContext("session", "Email", "alice@example.test", "Login", "alice", 1), cancellation.Token));
        Assert.NotNull(fake.ReservationOwner);
        Assert.Equal(fake.ReservationOwner, fake.RollbackOwner);
        Assert.Equal(fake.ReservationKey, fake.RollbackKey);
    }

    [Fact]
    public async Task Cleanup_failure_is_logged_and_the_next_round_succeeds()
    {
        var succeeded = Signal();
        var rounds = 0;
        var logger = new CaptureLogger();
        using var service = new TestCleanupService(token =>
        {
            if (Interlocked.Increment(ref rounds) == 1) throw new InvalidOperationException("one offline failure");
            succeeded.TrySetResult();
            return Task.CompletedTask;
        }, TimeSpan.FromMilliseconds(5), logger);
        await service.StartAsync(CancellationToken.None);
        try { await succeeded.Task.WaitAsync(TimeSpan.FromSeconds(5)); }
        finally { await service.StopAsync(CancellationToken.None); }
        Assert.True(rounds >= 2);
        Assert.Equal(1, logger.Errors);
        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task Cleanup_rounds_never_overlap_and_stopping_cancels_the_active_round()
    {
        var firstEntered = Signal();
        var releaseFirst = Signal();
        var secondEntered = Signal();
        var roundCancelled = Signal();
        var rounds = 0;
        var active = 0;
        var maximumActive = 0;
        using var service = new TestCleanupService(async token =>
        {
            var current = Interlocked.Increment(ref active);
            maximumActive = Math.Max(maximumActive, current);
            var round = Interlocked.Increment(ref rounds);
            try
            {
                if (round == 1)
                {
                    firstEntered.TrySetResult();
                    await releaseFirst.Task.WaitAsync(token);
                }
                else
                {
                    secondEntered.TrySetResult();
                    try { await Task.Delay(Timeout.InfiniteTimeSpan, token); }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        roundCancelled.TrySetResult();
                        throw;
                    }
                }
            }
            finally { Interlocked.Decrement(ref active); }
        }, TimeSpan.FromMilliseconds(5));
        await service.StartAsync(CancellationToken.None);
        try
        {
            await firstEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Task.Delay(40); // Several timer ticks pass while the first round is deliberately blocked.
            Assert.Equal(1, Volatile.Read(ref rounds));
            releaseFirst.TrySetResult();
            await secondEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally { await service.StopAsync(CancellationToken.None); }
        await roundCancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, maximumActive);
        Assert.Equal(0, active);
        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task Cleanup_cancellation_interrupts_the_timer_without_a_new_round()
    {
        var cleaned = Signal();
        var rounds = 0;
        CancellationToken roundToken = default;
        using var service = new TestCleanupService(token =>
        {
            roundToken = token;
            Interlocked.Increment(ref rounds);
            cleaned.TrySetResult();
            return Task.CompletedTask;
        }, TimeSpan.FromHours(1));
        await service.StartAsync(CancellationToken.None);
        try { await cleaned.Task.WaitAsync(TimeSpan.FromSeconds(5)); }
        finally { await service.StopAsync(CancellationToken.None); }
        Assert.True(roundToken.IsCancellationRequested);
        Assert.Equal(1, rounds);
        Assert.True(service.ExecuteTask!.IsCompletedSuccessfully);
    }

    [Fact]
    public void Token_pack_defaults_to_id_and_access_without_refresh()
    {
        var (cert, user, application) = TokenInputs();
        var pack = TokenUtil.GenerateCodeToken("code-with-hyphens", cert, user, application, "https://issuer.example.test", "openid email forbidden", "nonce");
        Assert.NotNull(pack.IdToken);
        Assert.NotNull(pack.AccessToken);
        Assert.Null(pack.RefreshToken);
    }

    [Theory]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    [InlineData(true, true, true)]
    public void Token_pack_only_generates_requested_tokens_and_keeps_claims_and_kid(bool id, bool access, bool refresh)
    {
        var (cert, user, application) = TokenInputs();
        var pack = TokenUtil.GenerateCodeToken("code-with-hyphens", cert, user, application, "https://issuer.example.test", "openid email forbidden", "nonce",
            includeIdToken: id, includeAccessToken: access, includeRefreshToken: refresh);
        Assert.Equal(id, pack.IdToken is not null);
        Assert.Equal(access, pack.AccessToken is not null);
        Assert.Equal(refresh, pack.RefreshToken is not null);
        using var publicCertificate = cert.ToPulibcX509Certificate2();
        foreach (var (token, type) in new[] { (pack.IdToken, "id_token"), (pack.AccessToken, "access_token"), (pack.RefreshToken, "refresh_token") })
        {
            if (token is null) continue;
            var parsed = new JwtSecurityToken(token);
            Assert.Equal(publicCertificate.Thumbprint, parsed.Header.Kid);
            Assert.Equal("RS256", parsed.Header.Alg);
            Assert.Equal("alice", parsed.Subject);
            Assert.Equal("https://issuer.example.test", parsed.Issuer);
            Assert.Contains("offline-client", parsed.Audiences);
            Assert.Equal("code-with-hyphens-" + type, parsed.Id);
            Assert.Equal(type, parsed.Claims.Single(claim => claim.Type == "token_type").Value);
            Assert.Equal("stamp", parsed.Claims.Single(claim => claim.Type == "security_stamp").Value);
            Assert.Equal("nonce", parsed.Claims.Single(claim => claim.Type == "nonce").Value);
            Assert.Equal(new[] { "email", "openid" }, parsed.Claims.Single(claim => claim.Type == "scope").Value.Split(' ').Order().ToArray());
        }
    }

    [Fact]
    public void Empty_token_pack_does_not_load_a_certificate_or_signing_key()
    {
        var invalidCertificate = new Cert { Name = "not-loaded", Type = "RSA", BitSize = 2048, CryptoAlgorithm = "RS", CryptoSHASize = 256,
            Certificate = "invalid-base64", PriviteKey = "invalid-base64" };
        var pack = TokenUtil.GenerateCodeToken("unused", invalidCertificate, new User(), new Application(), "", "", null,
            includeIdToken: false, includeAccessToken: false, includeRefreshToken: false);
        Assert.Null(pack.IdToken);
        Assert.Null(pack.AccessToken);
        Assert.Null(pack.RefreshToken);
    }

    private static T Deserialize<T>(string json, bool newtonsoft) => newtonsoft
        ? Newtonsoft.Json.JsonConvert.DeserializeObject<T>(json)! : JsonSerializer.Deserialize<T>(json)!;
    private static string Serialize<T>(T value, bool newtonsoft) => newtonsoft
        ? Newtonsoft.Json.JsonConvert.SerializeObject(value) : JsonSerializer.Serialize(value);
    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
    private static void AssertOptionalCancellation(MethodInfo method)
    {
        var parameter = method.GetParameters()[^1];
        Assert.Equal(typeof(CancellationToken), parameter.ParameterType);
        Assert.True(parameter.IsOptional);
    }

    private static (Cert, User, Application) TokenInputs()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=offline-net10-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1));
        var cert = new Cert { Name = "offline", Type = "RSA", BitSize = 2048, CryptoAlgorithm = "RS", CryptoSHASize = 256,
            Certificate = Convert.ToBase64String(certificate.Export(X509ContentType.Cert)), PriviteKey = Convert.ToBase64String(rsa.ExportPkcs8PrivateKey()) };
        return (cert, new User { Id = "alice", Name = "Alice", SecurityStamp = "stamp", Email = "alice@example.test" },
            new Application { ClientId = "offline-client", Scopes = ["email"], ExpiredSecond = 600, AccessExpiredSecond = 300 });
    }

    private sealed class TestCleanupService(Func<CancellationToken, Task> cleanup, TimeSpan interval, ILogger<CleanExpiredTokenService>? logger = null)
        : CleanExpiredTokenService(null!, logger ?? NullLogger<CleanExpiredTokenService>.Instance, interval)
    {
        protected override Task CleanExpiredTokensAsync(CancellationToken cancellationToken) => cleanup(cancellationToken);
    }

    private sealed class CaptureLogger : ILogger<CleanExpiredTokenService>
    {
        public int Errors;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Error) Interlocked.Increment(ref Errors);
        }
    }

    public class CancellationDatabase : DispatchProxy
    {
        public Action OnReserve { get; set; } = null!;
        public RedisKey? ReservationKey;
        public RedisValue? ReservationOwner;
        public RedisKey? RollbackKey;
        public RedisValue? RollbackOwner;
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(IDatabase.StringSetAsync))
            {
                ReservationKey = (RedisKey)args![0]!;
                ReservationOwner = (RedisValue)args[1]!;
                OnReserve();
                return Task.FromResult(true);
            }
            if (targetMethod.Name == nameof(IDatabase.ScriptEvaluateAsync))
            {
                Assert.Contains("== ARGV[1]", (string)args![0]!);
                RollbackKey = ((RedisKey[])args[1]!)[0];
                RollbackOwner = ((RedisValue[])args[2]!)[0];
                return Task.FromResult(RedisResult.Create(1));
            }
            throw new NotSupportedException("Offline test cannot make other Redis calls");
        }
    }
}
