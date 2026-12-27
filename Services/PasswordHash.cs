using AuthCenter.Models;
using Microsoft.EntityFrameworkCore.Query;
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;

namespace AuthCenter.Services;

/// <summary>Keep the verifier, method and salt together for both tracked and conditional writes.</summary>
public sealed class PasswordHash
{
    public const string DefaultMethod = "bcrypt";
    private const int SaltBytes = 16;

    private readonly string method;
    private readonly string hash;
    private readonly string? salt;

    private PasswordHash(string method, string hash, string? salt)
        => (this.method, this.hash, this.salt) = (method, hash, salt);

    // Fixed profiles keep the cost bounded. Preserve existing profiles when adding new ones.
    private static (HashAlgorithmName Algorithm, int Iterations, int Bytes)? Profile(string method) => method switch
    {
        "pbkdf2-sha256" => (HashAlgorithmName.SHA256, 600_000, 32),
        "pbkdf2-sha512" => (HashAlgorithmName.SHA512, 220_000, 64),
        "pbkdf2-sha1" => (HashAlgorithmName.SHA1, 1_400_000, 20),
        _ => null
    };

    public static bool IsSupported(string method) => method == DefaultMethod || Profile(method) is not null;

    internal static PasswordHash Create(string password, string method)
    {
        // BCrypt's encoded hash already contains the randomly generated salt and work factor.
        if (method == DefaultMethod) return new(method, BCrypt.Net.BCrypt.HashPassword(password), null);
        var profile = Profile(method) ?? throw new ValidationException("无效的密码哈希方式");
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, profile.Iterations, profile.Algorithm, profile.Bytes);
        return new(method, Convert.ToBase64String(hash), Convert.ToBase64String(salt));
    }

    public static bool Verify(User user, string password)
    {
        if (string.IsNullOrEmpty(user.Password)) return false;
        if (user.PasswordHashMethod == DefaultMethod)
        {
            try { return BCrypt.Net.BCrypt.Verify(password, user.Password); }
            catch (BCrypt.Net.SaltParseException) { return false; }
        }

        if (Profile(user.PasswordHashMethod) is not { } profile || user.PasswordSalt is null) return false;
        Span<byte> salt = stackalloc byte[SaltBytes];
        Span<byte> expected = stackalloc byte[profile.Bytes];
        if (!Convert.TryFromBase64String(user.PasswordSalt, salt, out var saltLength) || saltLength != salt.Length
            || !Convert.TryFromBase64String(user.Password, expected, out var hashLength) || hashLength != expected.Length)
            return false;

        var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, profile.Iterations, profile.Algorithm, profile.Bytes);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    public void ApplyTo(User user)
    {
        user.Password = hash;
        user.PasswordHashMethod = method;
        user.PasswordSalt = salt;
    }

    public UpdateSettersBuilder<User> ApplyTo(UpdateSettersBuilder<User> setters) => setters
        .SetProperty(u => u.Password, hash)
        .SetProperty(u => u.PasswordHashMethod, method)
        .SetProperty(u => u.PasswordSalt, salt);
}
