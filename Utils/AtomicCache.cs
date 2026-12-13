using StackExchange.Redis;
using System.Text;

namespace AuthCenter.Utils;

/// <summary>
/// Atomic operations on Microsoft.Extensions.Caching.StackExchangeRedis entries, not Redis strings.
/// RedisServiceRegistration supplies the same connection/database and InstancePrefix to both consumers.
/// These scripts only address the supplied key; they never enumerate the database.
/// </summary>
public static class AtomicCache
{
    public const string InstancePrefix = "HuiPass";

    internal const string ConsumeScript = """
        local value = redis.call('HGET', KEYS[1], 'data')
        if not value then return false end
        redis.call('DEL', KEYS[1])
        return value
        """;

    internal const string CompareAndDeleteScript = """
        local value = redis.call('HGET', KEYS[1], 'data')
        if not value or value ~= ARGV[1] then return 0 end
        return redis.call('DEL', KEYS[1])
        """;

    public static async Task<string?> ConsumeStringAsync(IDatabase database, string logicalKey)
    {
        var result = await database.ScriptEvaluateAsync(ConsumeScript,
            [(RedisKey)(InstancePrefix + logicalKey)]);
        return result.IsNull ? null : Encoding.UTF8.GetString((byte[])result!);
    }

    /// <summary>Consume only the exact grant that the caller has already validated.</summary>
    public static async Task<bool> RemoveStringIfEqualsAsync(IDatabase database, string logicalKey, string expected)
    {
        var result = await database.ScriptEvaluateAsync(CompareAndDeleteScript,
            [(RedisKey)(InstancePrefix + logicalKey)], [(RedisValue)Encoding.UTF8.GetBytes(expected)]);
        return (long)result == 1;
    }
}
