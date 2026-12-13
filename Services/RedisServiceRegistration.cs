using AuthCenter.Utils;
using Microsoft.Extensions.Caching.StackExchangeRedis;
using StackExchange.Redis;

namespace AuthCenter.Services;

/// <summary>Cache hashes and atomic operations must use the same connection, database and prefix.</summary>
public static class RedisServiceRegistration
{
    public static IServiceCollection AddAuthCenterRedis(this IServiceCollection services, string configuration)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(configuration);
        var options = ConfigurationOptions.Parse(configuration);
        options.DefaultDatabase ??= 0;
        services.AddSingleton<IConnectionMultiplexer>(_ => ConnectionMultiplexer.Connect(options));
        services.AddSingleton<IDatabase>(provider => provider.GetRequiredService<IConnectionMultiplexer>()
            .GetDatabase(options.DefaultDatabase.Value));
        services.AddStackExchangeRedisCache(_ => { });
        services.AddOptions<RedisCacheOptions>().Configure<IConnectionMultiplexer>((cache, connection) =>
        {
            cache.ConfigurationOptions = options;
            cache.InstanceName = AtomicCache.InstancePrefix;
            cache.ConnectionMultiplexerFactory = () => Task.FromResult(connection);
        });
        return services;
    }
}
