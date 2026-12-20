using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.EntityFrameworkCore;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuthCenter.Services;

public sealed class PaymentWebhookQueue
{
    private readonly SemaphoreSlim signal = new(0, int.MaxValue);
    public void Signal() { if (signal.CurrentCount == 0) signal.Release(); }
    public Task<bool> WaitAsync(TimeSpan timeout, CancellationToken ct) => signal.WaitAsync(timeout, ct);
}

public sealed class PaymentWebhookDispatcher(IServiceScopeFactory scopes, PaymentWebhookQueue queue,
    IConfiguration configuration, ILogger<PaymentWebhookDispatcher> logger) : BackgroundService
{
    public const int MaxAttempts = 5;
    public static readonly TimeSpan ReturnTimeout = TimeSpan.FromMinutes(2);

    public static PaymentNotification NotificationFor(PaymentOrder order)
    {
        var id = "evt_" + Guid.NewGuid().ToString("N");
        return new PaymentNotification
        {
            OrderNo = order.OrderNo, EventId = id, ApplicationId = order.ApplicationId, Url = order.NotifyUrl,
            Payload = JsonSerializer.Serialize(new
            {
                id, type = "payment.succeeded", order.OrderNo, order.AppOrderNo, order.BuyerId,
                order.ProductPublicId, order.TransactionId, order.State, order.Mode, order.Status,
                order.AmountMinor, order.Currency, order.ProviderId, order.ProviderChannel, order.Subject, order.PaidAt
            }, JsonSerializerOptions.Web)
        };
    }
    private readonly bool allowLoopback = configuration.GetValue("Payment:AllowLoopback", false);
    private HttpClient? client;

    private HttpClient CreateClient() => new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
        ConnectCallback = (context, ct) => ConnectSafeAsync(context, allowLoopback, ct)
    })
    {
        Timeout = TimeSpan.FromSeconds(5), MaxResponseContentBufferSize = 4096
    };

    private HttpClient Client => client ??= CreateClient();

    public override void Dispose()
    {
        client?.Dispose();
        base.Dispose();
    }

    private static async ValueTask<Stream> ConnectSafeAsync(SocketsHttpConnectionContext context, bool allowLoopback, CancellationToken ct)
    {
        var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct);
        foreach (var address in addresses)
        {
            if (IsBlocked(address, allowLoopback)) continue;
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch { socket.Dispose(); }
        }
        throw new HttpRequestException("Webhook address is not allowed");
    }

    private static bool IsBlocked(IPAddress address, bool allowLoopback)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return !allowLoopback;
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            return b[0] == 0 || b[0] == 10 || (b[0] == 100 && b[1] is >= 64 and <= 127)
                || (b[0] == 169 && b[1] == 254) || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 168) || (b[0] == 192 && b[1] == 0 && b[2] is 0 or 2)
                || (b[0] == 198 && b[1] is 18 or 19) || (b[0] == 198 && b[1] == 51 && b[2] == 100)
                || (b[0] == 203 && b[1] == 0 && b[2] == 113) || b[0] >= 224;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.IPv6None)
                || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast
                || address.IsIPv6Teredo) return true;
            var b = address.GetAddressBytes();
            if ((b[0] & 0xfe) == 0xfc) return true;
            return b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8
                || b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b;
        }
        return true;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var delay = TimeSpan.FromMinutes(1);
            try { delay = await ProcessDue(stoppingToken); }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                logger.LogWarning(ex, "Payment webhook dispatch failed");
            }
            try
            {
                await queue.WaitAsync(delay, stoppingToken);
            }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task<TimeSpan> ProcessDue(CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthCenterDbContext>();
        var now = DateTime.UtcNow;
        var due = await db.PaymentNotifications.Where(n => n.DeliveredAt == null && n.Attempts < MaxAttempts && n.NextAttemptAt <= now)
            .OrderBy(n => n.Id).Take(20).ToListAsync(ct);
        if (due.Count == 0)
        {
            var next = await db.PaymentNotifications.Where(n => n.DeliveredAt == null && n.Attempts < MaxAttempts)
                .OrderBy(n => n.NextAttemptAt).Select(n => (DateTime?)n.NextAttemptAt).FirstOrDefaultAsync(ct);
            if (next == null || next > now.AddSeconds(30)) return TimeSpan.FromSeconds(30);
            return next > now ? next.Value - now : TimeSpan.Zero;
        }
        foreach (var notification in due)
        {
            var app = await db.Application.AsNoTracking().SingleOrDefaultAsync(a => a.Id == notification.ApplicationId, ct);
            if (app == null)
            {
                notification.Attempts = MaxAttempts;
                notification.LastError = "应用不存在";
                await db.SaveChangesAsync(ct);
                continue;
            }
            try
            {
                var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
                var signature = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(app.ClientSecret ?? ""),
                    Encoding.UTF8.GetBytes(timestamp + "." + notification.Payload))).ToLowerInvariant();
                using var message = new HttpRequestMessage(HttpMethod.Post, notification.Url)
                {
                    Content = new StringContent(notification.Payload, Encoding.UTF8, "application/json")
                };
                message.Headers.TryAddWithoutValidation("X-Pay-Event-Id", notification.EventId);
                message.Headers.TryAddWithoutValidation("X-Pay-Signature", $"t={timestamp},v1={signature}");
                using var response = await Client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, ct);
                if (response.IsSuccessStatusCode)
                {
                    notification.DeliveredAt = DateTime.UtcNow;
                    notification.LastError = null;
                }
                else Fail(notification, $"HTTP {(int)response.StatusCode}");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                await db.SaveChangesAsync(CancellationToken.None);
                throw;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Fail(notification, ex.GetType().Name);
            }
            await db.SaveChangesAsync(ct);
        }
        return TimeSpan.Zero;
    }

    private void Fail(PaymentNotification notification, string error)
    {
        notification.Attempts++;
        notification.LastError = error.Length > 500 ? error[..500] : error;
        var delaySeconds = Math.Min(120, 10 * (1 << Math.Min(notification.Attempts - 1, 3)));
        notification.NextAttemptAt = DateTime.UtcNow.AddSeconds(delaySeconds);
        if (notification.Attempts >= MaxAttempts)
            logger.LogWarning("Payment webhook delivery exhausted for order {OrderNo}: {Error}", notification.OrderNo, error);
    }
}
