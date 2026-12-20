using AuthCenter.Data;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Services;

public sealed class PaymentOrderPollingService(IServiceScopeFactory scopes, IConfiguration configuration,
    ILogger<PaymentOrderPollingService> logger) : BackgroundService
{
    private readonly int intervalSeconds = Math.Clamp(configuration.GetValue("Payment:PollIntervalSeconds", 15), 5, 300);
    private readonly int maxAgeHours = Math.Clamp(configuration.GetValue("Payment:UnpaidMaxAgeHours", 24), 1, 168);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(intervalSeconds));
        do
        {
            try { await PollOnceAsync(stoppingToken); }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning(ex, "Payment order polling failed");
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    public async Task<int> PollOnceAsync(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<AuthCenterDbContext>();
        var module = services.GetRequiredService<PaymentModule>();
        if (!await module.EnabledAsync(db, ct)) return 0;
        var orders = services.GetRequiredService<PaymentOrderService>();
        var now = DateTime.UtcNow;
        var cutoff = now.AddHours(-maxAgeHours);
        var due = now.AddSeconds(-intervalSeconds);
        await db.PaymentTickets.Where(t => t.ExpiresAt <= now).ExecuteDeleteAsync(ct);

        // 没有渠道引用的 PAYING 只是进程中断留下的认领，短暂等待后释放回可重试。
        await db.PaymentOrders.Where(o => o.Status == PaymentOrderService.Paying && o.ProviderReference == null
                && o.UpdatedAt <= now.AddMinutes(-10))
            .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, PaymentOrderService.Pending)
                .SetProperty(o => o.UpdatedAt, now), ct);
        // 只有尚未发起渠道支付的订单按本地最大年龄过期；已发起订单必须等待渠道明确终态。
        await db.PaymentOrders.Where(o => o.Status == PaymentOrderService.Pending && o.ProviderReference == null
                && o.CreatedAt <= cutoff)
            .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, PaymentOrderService.Expired)
                .SetProperty(o => o.UpdatedAt, now), ct);
        var pending = await PaymentBindingService.OpenOrders(db)
            .Where(o => o.ProviderId != null && o.ProviderReference != null && o.UpdatedAt <= due)
            .OrderBy(o => o.UpdatedAt).Take(20).ToListAsync(ct);
        foreach (var order in pending)
        {
            try { await orders.SyncOrderAsync(order, false, ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                logger.LogWarning(ex, "Payment order polling failed for {OrderNo}", order.OrderNo);
                db.ChangeTracker.Clear();
            }
        }
        return pending.Count;
    }
}
