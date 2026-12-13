using Amazon.S3;
using Amazon.S3.Model;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Providers.StorageProvider;
using AuthCenter.Services;
using AuthCenter.Utils;
using AuthCenter.ViewModels.Request;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using System.Reflection;
using Xunit;

namespace AuthCenter.Tests;

public sealed class SecurityFlowTests
{
    [Fact]
    public void Email_first_factor_cannot_be_reused_as_an_enabled_second_factor()
    {
        var user = new User
        {
            EnableTotpMfa = true, TotpSecret = "JBSWY3DPEHPK3PXP", EnableEmailMfa = true,
            Email = "alice@example.test", EnablePhoneMfa = true, Phone = "+8613800000000", RecoveryCode = "stored"
        };
        var factors = MfaPolicy.AllowedFactors(user, "Email");
        Assert.DoesNotContain("Email", factors);
        Assert.Contains("TOTP", factors);
        Assert.Contains("SMS", factors);
        Assert.Contains("RecoveryCode", factors);
        user.EnableEmailMfa = false;
        Assert.DoesNotContain("Email", MfaPolicy.AllowedFactors(user, "Password"));
        user.EnablePhoneMfa = false;
        Assert.DoesNotContain("SMS", MfaPolicy.AllowedFactors(user, "Password"));
    }

    [Fact]
    public void Challenge_generation_must_match_the_current_enabled_account()
    {
        var user = new User { Id = "alice", SecurityStamp = "new" };
        Assert.False(MfaPolicy.IsCurrent(new CachedUser { Id = "alice", SecurityStamp = "old" }, user));
        Assert.False(MfaPolicy.IsCurrent(new CachedUser { Id = "alice" }, user));
        Assert.False(MfaPolicy.IsCurrent(new CachedUser { Id = "bob", SecurityStamp = "new" }, user));
        Assert.True(MfaPolicy.IsCurrent(new CachedUser { Id = "alice", SecurityStamp = "new" }, user));
        user.IsForbidden = true;
        Assert.False(MfaPolicy.IsCurrent(new CachedUser { Id = "alice", SecurityStamp = "new" }, user));
    }

    [Fact]
    public void Recovery_codes_are_hashed_and_empty_codes_never_validate()
    {
        var hash = BCrypt.Net.BCrypt.HashPassword("offline-recovery-code");
        Assert.NotEqual("offline-recovery-code", hash);
        Assert.True(MfaPolicy.VerifyRecoveryCode("offline-recovery-code", hash));
        Assert.False(MfaPolicy.VerifyRecoveryCode("wrong", hash));
        Assert.False(MfaPolicy.VerifyRecoveryCode("", ""));
        Assert.False(MfaPolicy.VerifyRecoveryCode("wrong", "$2-not-a-valid-hash"));
        Assert.True(MfaPolicy.VerifyRecoveryCode("legacy-code", "legacy-code"));
    }

    [Fact]
    public void Verification_code_context_binds_every_security_dimension()
    {
        var context = new VerificationCodeContext("session-a", "Email", "alice@example.test", "Mfa", "alice", 1, "generation", "challenge-a");
        var hash = VerificationCodeService.ContextHash(context);
        foreach (var different in new[]
        {
            context with { SessionId = "session-b" }, context with { Type = "SMS" },
            context with { Destination = "other@example.test" }, context with { Purpose = "Login" },
            context with { UserId = "bob" }, context with { ApplicationId = 2 },
            context with { SecurityStamp = "new-generation" }, context with { ChallengeId = "challenge-b" },
        }) Assert.NotEqual(hash, VerificationCodeService.ContextHash(different));
        Assert.Equal(hash, VerificationCodeService.ContextHash(context with { Type = "email", Destination = " ALICE@EXAMPLE.TEST " }));
        Assert.Equal("SMS", VerificationCodeService.NormalizeType("Phone"));
        Assert.Equal(3, VerificationCodeService.MaxAttempts);
    }

    [Theory]
    [InlineData("https://client.example.test/callback", true)]
    [InlineData("http://client.example.test/callback", false)]
    [InlineData("https://client.example.test/attacker", false)]
    [InlineData("https://client.example.test:8443/callback", false)]
    [InlineData("https://user@client.example.test/callback", false)]
    [InlineData("https://client.example.test/callback#fragment", false)]
    [InlineData("https://client.example.test/callback?next=attacker", false)]
    [InlineData("javascript:alert(1)", false)]
    public void Callback_allowlist_matches_the_complete_registered_uri(string candidate, bool allowed)
        => Assert.Equal(allowed, RedirectUriPolicy.IsAllowed(candidate, ["https://client.example.test/callback"]));

    [Theory]
    [InlineData("")]
    [InlineData("avatars")]
    [InlineData("nested/avatars")]
    public async Task Local_upload_creates_the_actual_parent_and_returns_an_accessible_path(string prefix)
    {
        var temporaryParent = Path.GetFullPath(AppContext.BaseDirectory);
        var root = Path.GetFullPath(Path.Combine(temporaryParent, "AuthCenterTests-" + Guid.NewGuid().ToString("N")));
        var marker = Path.Combine(root, ".authcenter-test-owned");
        Directory.CreateDirectory(root);
        await File.WriteAllTextAsync(marker, "disposable storage test");
        try
        {
            var storage = new LocalStorage(prefix, Path.Combine(root, "upload"));
            await using var content = new MemoryStream([1, 2, 3]);
            var file = await storage.AddFile(content, "original-name", "webp");
            var expected = Path.Combine(root, "upload", prefix.Replace('/', Path.DirectorySeparatorChar), file.Name);
            Assert.Equal(new byte[] { 1, 2, 3 }, await File.ReadAllBytesAsync(expected));
            Assert.Equal("/api/static/" + StoragePaths.ObjectKey(prefix, file.Name), file.Path);
            Assert.True(await storage.RemoveFile(file.Name));
            Assert.False(File.Exists(expected));
            Assert.False(await storage.RemoveFile("../outside.webp"));
        }
        finally
        {
            // Only delete the unique temporary directory we created and positively marked as test-owned.
            Assert.StartsWith(Path.Combine(temporaryParent, "AuthCenterTests-"), root);
            Assert.True(File.Exists(marker));
            Directory.Delete(root, recursive: true);
        }
    }

    [Theory]
    [InlineData("../escape")]
    [InlineData("avatars/../../escape")]
    [InlineData("C:/escape")]
    public void Storage_prefix_cannot_escape_its_root(string prefix)
        => Assert.Throws<ArgumentException>(() => StoragePaths.NormalizePrefix(prefix));

    [Theory]
    [InlineData("", "Path", "https://s3.example.test/bucket/")]
    [InlineData("avatars", "Path", "https://s3.example.test/bucket/avatars/")]
    [InlineData("nested/avatars", "Virtual-Host", "https://bucket.s3.example.test/nested/avatars/")]
    public async Task S3_upload_url_and_delete_use_the_exact_same_object_key(string prefix, string style, string expectedUrlPrefix)
    {
        var client = DispatchProxy.Create<IAmazonS3, FakeS3>();
        var fake = (FakeS3)(object)client;
        var storage = new S3("unused", "unused", "https://s3.example.test", "bucket", "us-east-1", prefix, style, client);
        await using var content = new MemoryStream([4, 5]);
        var file = await storage.AddFile(content, "old-name", "webp");
        Assert.NotNull(fake.Upload);
        Assert.Equal(StoragePaths.ObjectKey(prefix, file.Name), fake.Upload!.Key);
        Assert.Same(content, fake.Upload.InputStream);
        Assert.True(string.IsNullOrEmpty(fake.Upload.FilePath));
        Assert.Equal(expectedUrlPrefix + file.Name, file.Path);
        Assert.True(await storage.RemoveFile(file.Name));
        Assert.Equal(fake.Upload.Key, fake.Deleted!.Key);
    }

    [Fact]
    public void Security_stamp_migration_is_discoverable_and_generates_sql_without_a_database_connection()
    {
        var options = new DbContextOptionsBuilder<AuthCenterDbContext>()
            .UseNpgsql("Host=not-contacted.example.test;Database=offline;Username=offline;Password=unused")
            .UseSnakeCaseNamingConvention().Options;
        using var db = new AuthCenterDbContext(options);
        var property = db.Model.FindEntityType(typeof(User))!.FindProperty(nameof(User.SecurityStamp))!;
        Assert.True(property.IsConcurrencyToken);
        Assert.Contains("gen_random_uuid", property.GetDefaultValueSql());
        var migrations = db.GetService<IMigrationsAssembly>();
        Assert.Contains("20261116160000_AccountSecurityStamp", migrations.Migrations.Keys);
        var sql = db.GetService<IMigrator>().GenerateScript("20250902162146_2025-9-3-1", "20261116160000_AccountSecurityStamp");
        Assert.Contains("security_stamp", sql);
        Assert.Contains("gen_random_uuid()", sql);
        Assert.Contains("DELETE FROM \"web_authn_credential\"", sql);
        Assert.Contains("DELETE FROM \"user_thirdpart_infos\"", sql);
        Assert.Contains("NOT EXISTS", sql);
    }

    public class FakeS3 : DispatchProxy
    {
        public PutObjectRequest? Upload { get; private set; }
        public DeleteObjectRequest? Deleted { get; private set; }
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod?.Name == nameof(IAmazonS3.PutObjectAsync))
            {
                Upload = (PutObjectRequest)args![0]!;
                return Task.FromResult(new PutObjectResponse());
            }
            if (targetMethod?.Name == nameof(IAmazonS3.DeleteObjectAsync))
            {
                Deleted = (DeleteObjectRequest)args![0]!;
                return Task.FromResult(new DeleteObjectResponse());
            }
            throw new NotSupportedException("Offline S3 test must not make any other SDK calls");
        }
    }
}
