using AuthCenter.Data;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.HostServices;

public class CleanExpiredTokenService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<CleanExpiredTokenService> _logger;
    private readonly TimeSpan _interval;

    public CleanExpiredTokenService(IServiceScopeFactory scopeFactory, ILogger<CleanExpiredTokenService> logger)
        : this(scopeFactory, logger, TimeSpan.FromHours(2)) { }

    // A short interval and an overridden single round allow offline tests without a database.
    protected CleanExpiredTokenService(IServiceScopeFactory scopeFactory, ILogger<CleanExpiredTokenService> logger, TimeSpan interval)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
        _interval = interval;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Clean expired session service is running.");
        using var timer = new PeriodicTimer(_interval);
        try
        {
            // Preserve the immediate first cleanup, then await every round before the next tick.
            do
            {
                stoppingToken.ThrowIfCancellationRequested();
                try
                {
                    await CleanExpiredTokensAsync(stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception exception)
                {
                    _logger.LogError(exception, "Failed to clean expired session tokens; the next scheduled round will retry.");
                }
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
        finally
        {
            _logger.LogInformation("Clean expired session service is stopping.");
        }
    }

    protected virtual async Task CleanExpiredTokensAsync(CancellationToken cancellationToken)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();
        var context = scope.ServiceProvider.GetRequiredService<AuthCenterDbContext>();
        _logger.LogInformation("cleaning expired session token");
        var count = await context.UserSessions.Where(us => us.ExpiredAt < DateTimeOffset.UtcNow)
            .ExecuteDeleteAsync(cancellationToken);
        _logger.LogInformation("{count} Session has been cleaned", count);
    }
}
