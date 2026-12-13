using StackExchange.Redis;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuthCenter.Services;

public sealed record VerificationCodeContext(
    string SessionId, string Type, string Destination, string Purpose,
    string UserId, int ApplicationId, string SecurityStamp = "", string ChallengeId = "");

public interface IVerificationCodeService
{
    Task<string> CreateAsync(VerificationCodeContext context, string code);
    Task<bool> VerifyAsync(string id, VerificationCodeContext context, string code);
}

/// <summary>One code, one purpose, one session and one successful use. TTL is never extended by attempts.</summary>
public sealed class VerificationCodeService(IDatabase redis) : IVerificationCodeService
{
    public const int MaxAttempts = 3;
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    private const string Prefix = "HuiPass:Verification:v2:";
    private const string VerifyScript = """
        local raw = redis.call('GET', KEYS[1])
        if not raw then return 0 end
        local value = cjson.decode(raw)
        if value.ContextHash ~= ARGV[1] then return 0 end
        if value.Attempts >= tonumber(ARGV[3]) then redis.call('DEL', KEYS[1]); return 0 end
        if value.CodeHash == ARGV[2] then redis.call('DEL', KEYS[1]); return 1 end
        value.Attempts = value.Attempts + 1
        if value.Attempts >= tonumber(ARGV[3]) then redis.call('DEL', KEYS[1])
        else redis.call('SET', KEYS[1], cjson.encode(value), 'KEEPTTL') end
        return 0
        """;

    public async Task<string> CreateAsync(VerificationCodeContext context, string code)
    {
        if (string.IsNullOrWhiteSpace(code)) throw new ArgumentException("Code must not be empty", nameof(code));
        var id = Guid.NewGuid().ToString("N");
        var value = new { ContextHash = ContextHash(context), CodeHash = Hash(id + ":" + code), Attempts = 0 };
        await redis.StringSetAsync(Prefix + id, JsonSerializer.Serialize(value), Lifetime);
        return id;
    }

    public async Task<bool> VerifyAsync(string id, VerificationCodeContext context, string code)
    {
        if (!Guid.TryParseExact(id, "N", out _) || string.IsNullOrWhiteSpace(code)) return false;
        string contextHash;
        try { contextHash = ContextHash(context); }
        catch (ArgumentException) { return false; }
        var result = await redis.ScriptEvaluateAsync(VerifyScript, [Prefix + id],
            [contextHash, Hash(id + ":" + code), MaxAttempts]);
        return (int)result == 1;
    }

    public static string NormalizeType(string type) => type.ToUpperInvariant() switch
    {
        "EMAIL" => "Email",
        "SMS" or "PHONE" => "SMS",
        _ => ""
    };

    public static string ContextHash(VerificationCodeContext context)
    {
        var type = NormalizeType(context.Type);
        if (type == "" || string.IsNullOrEmpty(context.SessionId) || string.IsNullOrWhiteSpace(context.Destination)
            || string.IsNullOrWhiteSpace(context.Purpose) || context.ApplicationId <= 0)
            throw new ArgumentException("Incomplete verification context", nameof(context));
        var destination = context.Destination.Trim();
        if (type == "Email") destination = destination.ToUpperInvariant();
        return Hash(JsonSerializer.Serialize(context with { Type = type, Destination = destination }));
    }

    private static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}
