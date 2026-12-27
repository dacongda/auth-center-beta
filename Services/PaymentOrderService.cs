using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Utils;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using System.Security.Cryptography;

namespace AuthCenter.Services;

public sealed class PaymentOrderException(string message) : Exception(message);

public sealed class PaymentOrderService(AuthCenterDbContext db, PaymentModule module, IConfiguration configuration,
    PaymentWebhookQueue webhookQueue, PaymentSessions sessions, ILogger<PaymentOrderService>? logger = null)
{
    public const string Pending = "PENDING", Paying = "PAYING", Paid = "PAID", Failed = "FAILED",
        Expired = "EXPIRED", Cancelled = "CANCELLED";
    public const string AppTicket = "APP_TICKET", CenterResult = "CENTER_RESULT";
    public const long MaxAmount = 9_999_999_999;
    public PaymentSessions Sessions => sessions;

    public static bool IsCurrency(string? currency) => currency is { Length: 3 } && currency.All(char.IsAsciiLetterUpper);
    public static bool SupportsAmount(string? channel, string currency, long amountMinor) => channel switch
    {
        "Alipay" => currency == "CNY",
        "WeChatPay" => currency == "CNY" && amountMinor <= int.MaxValue,
        _ => true
    };

    public static bool IsReturnMode(string? mode) => mode is AppTicket or CenterResult;
    public static bool IsAllowedReturnUrl(Application app, string url) => RedirectUriPolicy.IsAllowed(url, app.RedirectUrls);

    public bool IsPublicUrl(string? value, out string normalized, bool allowEmpty = false)
    {
        normalized = value?.Trim() ?? "";
        if (normalized.Length == 0) return allowEmpty;
        if (normalized.Length > 1000 || !RedirectUriPolicy.IsConcrete(normalized)) return false;
        var uri = new Uri(normalized);
        return uri.IsLoopback ? configuration.GetValue<bool>("Payment:AllowLoopback") : uri.Scheme == Uri.UriSchemeHttps;
    }

    public string PublicBase()
    {
        var address = configuration["Modules:Payment:PublicUrl"];
        if (string.IsNullOrWhiteSpace(address)) address = configuration["ServerStrings:FrontEndUrl"];
        var origin = address?.Trim().TrimEnd('/');
        if (!RedirectUriPolicy.IsOrigin(origin) || !Uri.TryCreate(origin, UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback))
            throw new PaymentOrderException("未配置有效的支付公开地址");
        return origin!;
    }

    public string CheckoutUrl(string token) => PublicBase() + "/pay/checkout?token=" + Uri.EscapeDataString(token);
    private static string NewOrderNo() => "po_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12));

    public async Task<PaymentOrder> CreateAppOrder(Application app, string? appOrderNo, long amountMinor,
        string currency, string? subject, string? description, int providerId, string? returnUrl, string? notifyUrl,
        CancellationToken ct, string? buyerId = null)
    {
        if (string.IsNullOrWhiteSpace(subject) || subject.Length > 200 || description?.Length > 1000)
            throw new PaymentOrderException("商品信息无效");
        var provider = await ResolveProvider(providerId, app.Id, ct);
        var order = new PaymentOrder
        {
            OrderNo = NewOrderNo(), ApplicationId = app.Id, Mode = "APP", AppOrderNo = Normalize(appOrderNo),
            BuyerId = Normalize(buyerId), AmountMinor = amountMinor, Currency = currency,
            Subject = subject.Trim(), Description = description?.Trim() ?? "",
            ProviderId = provider.Id, ProviderChannel = provider.SubType, ReturnMode = CenterResult,
            ReturnUrl = returnUrl?.Trim() ?? "", NotifyUrl = notifyUrl?.Trim() ?? ""
        };
        return await SaveOrderAsync(order, app, ct);
    }

    public async Task<PaymentOrder> CreateProductOrder(PaymentProduct product, int? requestedProviderId,
        string? returnMode, string? returnUrl, string? notifyUrl, int? applicationId, string? appOrderNo,
        string? state, CancellationToken ct, string? buyerId = null)
    {
        if (!product.Enabled) throw new PaymentOrderException("商品未上架");
        if (applicationId.HasValue && applicationId != product.ApplicationId)
            throw new PaymentOrderException("无权使用该商品");
        var owner = await db.Application.AsNoTracking().SingleOrDefaultAsync(a => a.Id == product.ApplicationId, ct)
            ?? throw new PaymentOrderException("商品所属应用不存在");
        var provider = requestedProviderId is int id ? await ResolveProductProvider(product, id, ct) : null;
        var order = new PaymentOrder
        {
            OrderNo = NewOrderNo(), ApplicationId = product.ApplicationId, Mode = "CENTER",
            ProductId = product.Id, ProductPublicId = product.PublicId, AppOrderNo = Normalize(appOrderNo),
            BuyerId = Normalize(buyerId), AmountMinor = product.AmountMinor, Currency = product.Currency,
            Subject = product.Name, Description = product.Description, ProviderId = provider?.Id,
            ProviderChannel = provider?.SubType, ReturnMode = Normalize(returnMode) ?? product.DefaultReturnMode,
            ReturnUrl = Normalize(returnUrl) ?? product.DefaultReturnUrl,
            NotifyUrl = Normalize(notifyUrl) ?? product.NotifyUrl, State = state
        };
        return await SaveOrderAsync(order, owner, ct);
    }

    private static string? Normalize(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private async Task<PaymentOrder> SaveOrderAsync(PaymentOrder order, Application owner, CancellationToken ct)
    {
        // 在写入前验证配置，避免留下无法进入收银台的订单。
        PublicBase();
        if (order.AmountMinor is <= 0 or > MaxAmount || !IsCurrency(order.Currency)
            || !SupportsAmount(order.ProviderChannel, order.Currency, order.AmountMinor))
            throw new PaymentOrderException("订单金额或币种无效");
        if (order.AppOrderNo?.Length > 128 || order.BuyerId?.Length > 128 || order.State?.Length > 256)
            throw new PaymentOrderException("应用订单号、购买者标识或附加状态过长");
        if (!IsReturnMode(order.ReturnMode) || !IsPublicUrl(order.ReturnUrl, out _, order.ReturnMode != AppTicket)
            || !IsPublicUrl(order.NotifyUrl, out _, order.Mode == "APP" || order.ReturnMode == AppTicket))
            throw new PaymentOrderException("返回模式、返回地址或通知地址无效");
        if (order.ReturnUrl.Length != 0 && !IsAllowedReturnUrl(owner, order.ReturnUrl))
            throw new PaymentOrderException("返回地址未在应用回调地址中登记");

        var previous = db.PaymentOrders.Where(o => o.ApplicationId == order.ApplicationId && o.AppOrderNo == order.AppOrderNo);
        if (order.AppOrderNo != null && await previous.SingleOrDefaultAsync(ct) is { } existing)
            return Reuse(existing, order);

        sessions.Initialize(order);
        db.PaymentOrders.Add(order);
        try { await db.SaveChangesAsync(ct); return order; }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException
            { ConstraintName: "ux_payment_orders_application_id_app_order_no" })
        {
            // 并发提交时，唯一索引的胜者和普通重试走同一套参数核对。
            db.Entry(order).State = EntityState.Detached;
            return Reuse(await previous.SingleAsync(ct), order);
        }
    }

    private static PaymentOrder Reuse(PaymentOrder existing, PaymentOrder input)
    {
        if (existing.Mode != input.Mode || existing.ProductId != input.ProductId || existing.BuyerId != input.BuyerId
            || existing.AmountMinor != input.AmountMinor || existing.Currency != input.Currency
            || existing.Subject != input.Subject || existing.Description != input.Description
            || existing.ProviderId != input.ProviderId && input.ProviderId != null
            || existing.ReturnMode != input.ReturnMode || existing.ReturnUrl != input.ReturnUrl
            || existing.NotifyUrl != input.NotifyUrl || existing.State != input.State)
            throw new PaymentOrderException("该应用订单号已用于不同的支付订单");
        if (existing.Status is not (Pending or Paying))
            throw new PaymentOrderException("该应用订单已处理，请查询订单状态");
        return existing;
    }

    public async Task<Provider> ResolveProvider(int providerId, int applicationId, CancellationToken ct)
    {
        var provider = await db.Provider.AsNoTracking().SingleOrDefaultAsync(p => p.Id == providerId && p.Type == "Payment", ct);
        if (provider?.PaymentInstance == null || string.IsNullOrEmpty(provider.PaymentSettings))
            throw new PaymentOrderException("支付提供商未配置");
        if (!await db.PaymentBindings.AnyAsync(b => b.ProviderId == providerId && b.ApplicationId == applicationId && b.IsActive, ct))
            throw new PaymentOrderException("支付提供商未绑定到该应用");
        return provider;
    }

    private Task<Provider> ResolveProductProvider(PaymentProduct product, int providerId, CancellationToken ct)
    {
        if (!product.ProviderIds.Contains(providerId)) throw new PaymentOrderException("该商品不支持此支付方式");
        return ResolveProvider(providerId, product.ApplicationId, ct);
    }

    private static (int, PaymentModule.CreateResult?) CurrentPayment(PaymentOrder order) => order.Status switch
    {
        Paid => (200, new(order.ProviderReference ?? "")),
        Paying when order.ProviderReference != null && (order.ProviderRedirectUrl != null || order.ProviderQrCode != null)
            => (200, new(order.ProviderReference, order.ProviderRedirectUrl, order.ProviderQrCode)),
        _ => (409, null)
    };

    public async Task<(int Status, PaymentModule.CreateResult? Result)> PayAsync(PaymentOrder order, string token,
        int? providerId, CancellationToken ct, string? payerClientIp = null)
    {
        if (order.CheckoutTokenExpiresAt <= DateTime.UtcNow || order.CheckoutTokenHash != PaymentSessions.Hash(token)) return (410, null);
        // H5 links expire in five minutes and depend on the payer's IP. Only persist the
        // order reference. A fresh checkout can request another link for the same order.
        var refreshH5 = order is { Status: Paying, ProviderChannel: "WeChatPay", ProviderReference: not null,
            ProviderQrCode: null, ProviderRedirectUrl: null };
        if (order.Status != Pending && !refreshH5) return CurrentPayment(order);
        Provider provider;
        var selectedAtCheckout = order.ProviderId == null;
        if (order.ProviderId is int selected)
        {
            if (providerId != null && providerId != selected) throw new PaymentOrderException("订单支付方式不可更改");
            provider = await ResolveProvider(selected, order.ApplicationId, ct);
        }
        else
        {
            if (providerId == null) throw new PaymentOrderException("请选择支付方式");
            var product = await db.PaymentProducts.FindAsync([order.ProductId], ct);
            if (product == null || product.ApplicationId != order.ApplicationId) throw new PaymentOrderException("商品不存在");
            provider = await ResolveProductProvider(product, providerId.Value, ct);
        }
        if (!SupportsAmount(provider.SubType, order.Currency, order.AmountMinor))
            throw new PaymentOrderException("支付方式不支持该金额或币种");
        var callback = await db.PaymentBindings.AsNoTracking().SingleOrDefaultAsync(b => b.ProviderId == provider.Id
            && b.ApplicationId == order.ApplicationId && b.IsActive, ct) ?? throw new PaymentOrderException("支付提供商未绑定");
        var origin = PublicBase();
        var row = db.PaymentOrders.Where(o => o.OrderNo == order.OrderNo);
        var claimed = await row.Where(o => (refreshH5
                ? o.Status == Paying && o.ProviderReference == order.ProviderReference && o.UpdatedAt == order.UpdatedAt
                : o.Status == Pending) && o.CheckoutTokenHash == order.CheckoutTokenHash
                && o.CheckoutTokenExpiresAt > DateTime.UtcNow)
            .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, Paying)
                .SetProperty(o => o.ProviderId, provider.Id).SetProperty(o => o.ProviderChannel, provider.SubType)
                .SetProperty(o => o.UpdatedAt, DateTime.UtcNow), ct);
        if (claimed == 0)
        {
            await db.Entry(order).ReloadAsync(ct);
            return CurrentPayment(order);
        }

        // 渠道调用有独立超时；浏览器断开后仍要持久化结果。回调可能先于下单响应到达。
        int status;
        PaymentModule.CreateResult? result;
        try
        {
            (status, result) = await module.CreateAsync(provider.SubType, provider.PaymentInstance!.Value,
                provider.PaymentSettings, order.OrderNo, order.AmountMinor, order.Currency, order.Subject,
                $"{origin}/api/pay/provider-return/{order.OrderNo}?token={Uri.EscapeDataString(token)}",
                $"{origin}/api/modules/payment/notify/{provider.SubType}/{callback.CallbackId:N}",
                CheckoutUrl(token) + "&cancelled=1", CancellationToken.None, payerClientIp);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            logger?.LogWarning(ex, "Payment provider create failed for {OrderNo}", order.OrderNo);
            await ReleaseClaimAsync(order.OrderNo, selectedAtCheckout);
            await db.Entry(order).ReloadAsync(CancellationToken.None);
            return (503, null);
        }
        var ephemeral = provider.SubType == "WeChatPay" && result?.RedirectUrl != null;
        if (status == 200 && !string.IsNullOrWhiteSpace(result?.Reference))
        {
            await row.Where(o => o.ProviderReference == null && (o.Status == Paying || o.Status == Paid))
                .ExecuteUpdateAsync(s => s.SetProperty(o => o.ProviderReference, result.Reference)
                    .SetProperty(o => o.ProviderRedirectUrl, o => o.Status == Paying && !ephemeral ? result.RedirectUrl : null)
                    .SetProperty(o => o.ProviderQrCode, o => o.Status == Paying ? result.QrCode : null)
                    .SetProperty(o => o.UpdatedAt, DateTime.UtcNow));
        }
        else
        {
            await ReleaseClaimAsync(order.OrderNo, selectedAtCheckout);
        }
        await db.Entry(order).ReloadAsync();
        if (order.Status == Paying && ephemeral && order.ProviderReference == result!.Reference)
            return (200, result);
        if (order.Status == Pending || refreshH5 && order.Status == Paying)
            return (status == 400 ? 400 : 503, null);
        return CurrentPayment(order);
    }

    private Task<int> ReleaseClaimAsync(string orderNo, bool clearProvider) => db.PaymentOrders.Where(o => o.OrderNo == orderNo
            && o.Status == Paying && o.ProviderReference == null)
        .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, Pending)
            .SetProperty(o => o.ProviderId, o => clearProvider ? null : o.ProviderId)
            .SetProperty(o => o.ProviderChannel, o => clearProvider ? null : o.ProviderChannel)
            .SetProperty(o => o.UpdatedAt, DateTime.UtcNow));

    public async Task SyncOrderAsync(PaymentOrder order, bool confirm, CancellationToken ct)
    {
        if (order.Status is not (Pending or Paying) || order.ProviderId == null || order.ProviderReference == null) return;
        // 利用数据库更新时间原子抢占本次查单，不为每个历史订单保留进程锁。
        var now = DateTime.UtcNow;
        var due = now.AddSeconds(-3);
        var open = db.PaymentOrders.Where(o => o.OrderNo == order.OrderNo && (o.Status == Pending || o.Status == Paying));
        var claimed = await open.Where(o => o.UpdatedAt == order.UpdatedAt && (confirm || o.UpdatedAt <= due))
            .ExecuteUpdateAsync(s => s.SetProperty(o => o.UpdatedAt, now), ct);
        await db.Entry(order).ReloadAsync(ct);
        if (claimed == 0 || order.Status is not (Pending or Paying)) return;

        var provider = await db.Provider.AsNoTracking().SingleOrDefaultAsync(p => p.Id == order.ProviderId && p.Type == "Payment", ct);
        if (provider?.PaymentInstance == null || string.IsNullOrEmpty(provider.PaymentSettings)) return;
        var reference = provider.SubType is "Stripe" or "PayPal" ? order.ProviderReference : order.OrderNo;
        var (status, result) = await module.QueryAsync(provider.SubType, provider.PaymentInstance.Value,
            provider.PaymentSettings, reference, order.OrderNo, ct, confirm || provider.SubType == "PayPal");
        if (status != 200 || result == null || result.Reference != reference)
        {
            logger?.LogWarning("Payment query unavailable or mismatched for {OrderNo} (HTTP {Status})", order.OrderNo, status);
            return;
        }
        if (result.Status == Paid)
        {
            if (result.AmountMinor != order.AmountMinor || !string.Equals(result.Currency, order.Currency, StringComparison.OrdinalIgnoreCase))
            {
                logger?.LogWarning("Payment amount mismatch for {OrderNo}", order.OrderNo);
                return;
            }
            await MarkPaidAsync(order, result.TransactionId, ct);
        }
        else if (result.Status is Failed or Expired or Cancelled)
        {
            await open.ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, result.Status)
                .SetProperty(o => o.UpdatedAt, DateTime.UtcNow), ct);
            await db.Entry(order).ReloadAsync(ct);
        }
    }

    public async Task MarkPaidAsync(PaymentOrder order, string? transactionId, CancellationToken ct, PaymentEvent? paymentEvent = null)
    {
        // 只有首次从未支付转为已支付的请求创建通知；事件、入账和通知一起提交。
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var now = DateTime.UtcNow;
        var changed = await db.PaymentOrders.Where(o => o.OrderNo == order.OrderNo && o.ProviderId == order.ProviderId
                && (o.Status == Pending || o.Status == Paying))
            .ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, Paid).SetProperty(o => o.PaidAt, now)
                .SetProperty(o => o.TransactionId, transactionId).SetProperty(o => o.UpdatedAt, now), ct);
        await db.Entry(order).ReloadAsync(ct);
        if (order.Status != Paid) logger?.LogWarning("Late payment for {OrderNo} ({Status})", order.OrderNo, order.Status);
        if (paymentEvent != null) db.PaymentEvents.Add(paymentEvent);
        var notify = changed == 1 && order.NotifyUrl.Length > 0;
        if (notify) db.PaymentNotifications.Add(PaymentWebhookDispatcher.NotificationFor(order));
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        if (notify) webhookQueue.Signal();
    }
}
