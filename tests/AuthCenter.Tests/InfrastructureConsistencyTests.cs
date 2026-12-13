using AuthCenter.Services;
using AuthCenter.Utils;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Session;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Caching.StackExchangeRedis;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using StackExchange.Redis;
using System.Reflection;
using System.Text;
using Xunit;

namespace AuthCenter.Tests;

public sealed class InfrastructureConsistencyTests
{
    [Fact]
    public async Task Existing_cookie_with_evicted_server_state_gets_a_stable_session_id_again()
    {
        using var loggerFactory = LoggerFactory.Create(_ => { });
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        const string key = "offline-session-cookie-key";
        DistributedSession Session(bool fresh = false) => new(cache, key, TimeSpan.FromDays(30), TimeSpan.FromSeconds(2), () => true, loggerFactory, fresh);
        var original = Session(true);
        original.SetString("old-marker", "1");
        await original.CommitAsync();
        Assert.Equal(original.Id, Session().Id);
        await cache.RemoveAsync(key);
        var recovered = Session();
        var context = new DefaultHttpContext { Session = recovered };
        context.Request.Headers.Cookie = "AuthCenter.Session=existing-cookie";
        var nextCalled = false;
        var middleware = new SessionInitializationMiddleware(http =>
        {
            Assert.NotNull(http.Session);
            nextCalled = true;
            _ = http.Session.Id;
            return Task.CompletedTask;
        });
        await middleware.InvokeAsync(context);
        var recoveredId = recovered.Id;
        await recovered.CommitAsync();
        Assert.True(nextCalled);
        Assert.Equal(recoveredId, Session().Id);
        var following = Session();
        await middleware.InvokeAsync(new DefaultHttpContext { Session = following });
        await following.CommitAsync();
        Assert.Equal(recoveredId, Session().Id);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public async Task Cache_and_atomic_consumption_share_the_configured_database_and_prefix(int databaseIndex)
    {
        var database = DispatchProxy.Create<IDatabase, OfflineDatabase>();
        var state = (OfflineDatabase)(object)database;
        state.Index = databaseIndex;
        var connection = DispatchProxy.Create<IConnectionMultiplexer, OfflineConnection>();
        var fake = (OfflineConnection)(object)connection;
        fake.Database = database;
        fake.DefaultDatabase = databaseIndex;
        state.Multiplexer = connection;
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthCenterRedis($"offline.invalid:6379,defaultDatabase={databaseIndex}");
        // Replace the lazy connection registration. Resolving services below never opens a real socket.
        services.AddSingleton(connection);
        using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<RedisCacheOptions>>().Value;
        Assert.Equal(databaseIndex, options.ConfigurationOptions!.DefaultDatabase);
        Assert.Equal(AtomicCache.InstancePrefix, options.InstanceName);
        Assert.Same(connection, await options.ConnectionMultiplexerFactory!());
        Assert.Same(database, provider.GetRequiredService<IDatabase>());
        state.Value = Encoding.UTF8.GetBytes("bound-cache-value");
        var cache = provider.GetRequiredService<IDistributedCache>();
        Assert.Equal("bound-cache-value", await cache.GetStringAsync("Login:OAuth:Code:offline"));
        Assert.Equal("bound-cache-value", await AtomicCache.ConsumeStringAsync(database, "Login:OAuth:Code:offline"));
        Assert.All(fake.SelectedDatabases, index => Assert.Equal(databaseIndex, index));
        Assert.All(state.Keys, key => Assert.Equal(AtomicCache.InstancePrefix + "Login:OAuth:Code:offline", key));
        Assert.Null(await AtomicCache.ConsumeStringAsync(database, "Login:OAuth:Code:offline"));
    }

    public class OfflineConnection : DispatchProxy
    {
        public IDatabase Database { get; set; } = null!;
        public int DefaultDatabase { get; set; }
        public List<int> SelectedDatabases { get; } = [];
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            switch (targetMethod?.Name)
            {
                case "GetDatabase":
                    var requested = (int)args![0]!;
                    SelectedDatabases.Add(requested == -1 ? DefaultDatabase : requested);
                    return Database;
                case "get_IsConnected": return true;
                case "get_Configuration": return "offline.invalid";
                case "add_ConnectionFailed":
                case "remove_ConnectionFailed":
                case "add_ConnectionRestored":
                case "remove_ConnectionRestored":
                case "Dispose":
                case "Close": return null;
                case "CloseAsync": return Task.CompletedTask;
                default: throw new NotSupportedException("Offline Redis connection: " + targetMethod?.Name);
            }
        }
    }

    public class OfflineDatabase : DispatchProxy
    {
        public int Index { get; set; }
        public IConnectionMultiplexer Multiplexer { get; set; } = null!;
        public byte[]? Value { get; set; }
        public List<string> Keys { get; } = [];
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod?.Name == "get_Database") return Index;
            if (targetMethod?.Name == "get_Multiplexer") return Multiplexer;
            if (targetMethod?.Name == "HashGetAsync")
            {
                Keys.Add(((RedisKey)args![0]!).ToString());
                return Task.FromResult(new RedisValue[] { -1, -1, Value is null ? RedisValue.Null : Value });
            }
            if (targetMethod?.Name == "ScriptEvaluateAsync")
            {
                Keys.Add(((RedisKey[])args![1]!)[0].ToString());
                var value = Value;
                Value = null;
                return Task.FromResult(RedisResult.Create(value is null ? RedisValue.Null : value));
            }
            throw new NotSupportedException("Offline Redis database: " + targetMethod?.Name);
        }
    }
}
