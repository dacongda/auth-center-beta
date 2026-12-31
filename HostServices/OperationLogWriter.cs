using AuthCenter.Data;
using AuthCenter.Models;
using System.Threading.Channels;

namespace AuthCenter.HostServices;

public sealed class OperationLogQueue
{
    // TryWrite never waits for capacity. Do not run a consumer continuation on a request thread.
    private readonly Channel<OperationLog> _channel = Channel.CreateBounded<OperationLog>(
        new BoundedChannelOptions(4096) { SingleReader = true, AllowSynchronousContinuations = false });
    private long _dropped;

    public void Enqueue(OperationLog entry)
    {
        if (!_channel.Writer.TryWrite(entry)) Interlocked.Increment(ref _dropped);
    }

    internal ChannelReader<OperationLog> Reader => _channel.Reader;
    internal long TakeDropped() => Interlocked.Exchange(ref _dropped, 0);
    internal void Complete() => _channel.Writer.TryComplete();
}

public sealed class OperationLogWriter(OperationLogQueue queue, IServiceScopeFactory scopes,
    ILogger<OperationLogWriter> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var batch = new List<OperationLog>(64);
        while (await queue.Reader.WaitToReadAsync(stoppingToken))
        {
            var dropped = queue.TakeDropped();
            if (dropped > 0) logger.LogWarning("Operation audit queue full: {Count} entries dropped", dropped);
            batch.Clear();
            while (batch.Count < 64 && queue.Reader.TryRead(out var entry)) batch.Add(entry);

            for (var attempt = 1; ; attempt++)
            {
                try
                {
                    await using var scope = scopes.CreateAsyncScope();
                    var db = scope.ServiceProvider.GetRequiredService<AuthCenterDbContext>();
                    db.OperationLogs.AddRange(batch);
                    await db.SaveChangesAsync(stoppingToken);
                    break;
                }
                catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                {
                    if (attempt >= 3)
                    {
                        logger.LogError(ex, "Failed to persist {Count} operation audit entries after retries", batch.Count);
                        break;
                    }
                    logger.LogWarning(ex, "Operation audit write failed; retrying in a new scope");
                    await Task.Delay(TimeSpan.FromMilliseconds(250 * attempt), stoppingToken);
                }
            }
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        // Drain accepted entries before BackgroundService cancels the worker, up to the host deadline.
        queue.Complete();
        try
        {
            if (ExecuteTask is not null) await ExecuteTask.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            logger.LogWarning("Shutdown deadline reached before operation audit queue drained");
        }
        finally
        {
            await base.StopAsync(cancellationToken);
        }
    }
}
