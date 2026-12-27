using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace AuthCenter.Controllers;

[ApiController]
[Authorize(Policy = ManagementScope.PlatformPolicy)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[Route("api/modules/payment")]
public sealed class PaymentController(AuthCenterDbContext db, PaymentModule module, IConfiguration config,
    PaymentOrderService orders, ILogger<PaymentController>? logger = null) : ControllerBase
{
    private async Task<int?> Version(CancellationToken ct)
    {
        if (!module.Installed) return null;
        var state = await PaymentModule.Latest(db).FirstOrDefaultAsync(ct);
        return state?.Enabled == true ? state.Version : null;
    }

    private string CallbackUrl(string channel, Guid id)
    {
        var address = config["Modules:Payment:PublicUrl"];
        if (string.IsNullOrWhiteSpace(address)) address = config["ServerStrings:FrontEndUrl"];
        var path = $"/api/modules/payment/notify/{channel}/{id:N}";
        return Uri.TryCreate(address, UriKind.Absolute, out var uri) && (uri.Scheme == "https" || uri.IsLoopback)
            ? uri.GetLeftPart(UriPartial.Authority) + path : path;
    }

    [HttpGet("providers")]
    public async Task<IActionResult> Providers(CancellationToken ct)
    {
        if (await Version(ct) is not int version) return NotFound();
        var providers = await db.Provider.AsNoTracking().Where(p => p.Type == "Payment").OrderBy(p => p.Id)
            .Select(p => new { p.Id, p.Name, p.DisplayName, Channel = p.SubType, p.PaymentMerchant, Configured = p.PaymentSettings != null }).ToListAsync(ct);
        var bindings = await (from b in db.PaymentBindings join a in db.Application on b.ApplicationId equals a.Id
                              where b.IsActive
                              select new { b.ProviderId, b.CallbackId, a.Id, a.Name }).ToDictionaryAsync(x => x.ProviderId, ct);
        var items = providers.Select(p =>
        {
            var binding = bindings.GetValueOrDefault(p.Id);
            return new { p.Id, p.Name, p.DisplayName, p.Channel, merchant = p.PaymentMerchant ?? "",
                configured = p.Configured, applicationId = binding?.Id, applicationName = binding?.Name,
                callbackUrl = binding == null ? "" : CallbackUrl(p.Channel, binding.CallbackId) };
        });
        return Ok(JSONResult.ResponseOk(new { version, items }));
    }

    public sealed record EditProvider(string Name, string? DisplayName, string Channel, Dictionary<string, string>? Settings);

    [HttpPost("providers")]
    [RequestSizeLimit(32768)]
    public Task<IActionResult> Add(EditProvider input, CancellationToken ct) => Save(null, input, ct);

    [HttpPut("providers/{id:int}")]
    [RequestSizeLimit(32768)]
    public Task<IActionResult> Edit(int id, EditProvider input, CancellationToken ct) => Save(id, input, ct);

    private async Task<IActionResult> Save(int? id, EditProvider input, CancellationToken ct)
    {
        if (await Version(ct) is not int version) return NotFound();
        if (!PaymentModule.KnownChannel(input.Channel) || string.IsNullOrWhiteSpace(input.Name) || input.Name.Length > 128
            || input.DisplayName?.Length > 128 || (id == null && input.Settings == null)) return BadRequest();
        var provider = id == null ? new Models.Provider { Name = input.Name.Trim(), Type = "Payment", SubType = input.Channel,
            PaymentInstance = Guid.NewGuid(), CreatedAt = DateTime.UtcNow } :
            await db.Provider.SingleOrDefaultAsync(p => p.Id == id && p.Type == "Payment" && p.SubType == input.Channel, ct);
        if (provider == null) return NotFound();
        if (input.Settings != null)
        {
            provider.PaymentInstance ??= Guid.NewGuid();
            var (status, result) = await module.ConfigureAsync(input.Channel, provider.PaymentInstance.Value, input.Settings, ct);
            if (status != 200 || result == null) return StatusCode(status == 400 ? 400 : 503,
                JSONResult.ResponseError(status == 400 ? "请检查商户标识与验签配置" : "支付服务不可用"));
            provider.PaymentMerchant = result.Merchant;
            provider.PaymentSettings = result.ProtectedSettings;
        }
        provider.Name = input.Name.Trim();
        provider.DisplayName = input.DisplayName?.Trim() ?? "";
        provider.UpdatedAt = DateTime.UtcNow;
        if (id == null) db.Provider.Add(provider);
        if (await Version(ct) != version) return Conflict();
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException e) when (e.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        { return Conflict(JSONResult.ResponseError("提供商名称已存在")); }
        return Ok(JSONResult.ResponseOk(new { provider.Id }));
    }

    [HttpDelete("providers/{id:int}")]
    public async Task<IActionResult> Delete(int id, CancellationToken ct)
    {
        if (await Version(ct) == null) return NotFound();
        await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct);
        if (await db.PaymentBindings.AnyAsync(b => b.ProviderId == id && b.IsActive, ct))
            return Conflict(JSONResult.ResponseError("请先解除应用绑定"));
        if (await db.PaymentProducts.AnyAsync(p => p.ProviderIds.Contains(id), ct)) return Conflict(JSONResult.ResponseError("商品仍引用此支付提供商"));
        if (await PaymentBindingService.OpenOrders(db).AnyAsync(o => o.ProviderId == id, ct))
            return Conflict(JSONResult.ResponseError("存在未结束的订单"));
        await db.PaymentBindings.Where(b => b.ProviderId == id && !b.IsActive).ExecuteDeleteAsync(ct);
        var deleted = await db.Provider.Where(p => p.Id == id && p.Type == "Payment").ExecuteDeleteAsync(ct);
        await transaction.CommitAsync(ct);
        return deleted == 0 ? NotFound() : Ok(JSONResult.ResponseOk());
    }

    [HttpGet("apps")]
    public async Task<IActionResult> Apps(CancellationToken ct)
    {
        if (await Version(ct) == null) return NotFound();
        return Ok(JSONResult.ResponseOk(await db.Application.AsNoTracking().OrderBy(a => a.Id)
            .Select(a => new { a.Id, a.Name, a.DisplayName, a.ClientId }).ToListAsync(ct)));
    }

    public sealed record ProductInput(int ApplicationId, string Name, string Description, long AmountMinor,
        string Currency, int[] ProviderIds, bool Enabled, string DefaultReturnMode, string DefaultReturnUrl,
        string NotifyUrl);

    [HttpGet("products")]
    public async Task<IActionResult> Products(CancellationToken ct)
    {
        var version = await Version(ct);
        if (version == null) return NotFound();
        var items = await db.PaymentProducts.AsNoTracking().OrderBy(p => p.Id).ToListAsync(ct);
        var apps = await db.Application.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Name, ct);
        return Ok(JSONResult.ResponseOk(new
        {
            version, items = items.Select(p => new
            {
                p.Id, p.PublicId, p.ApplicationId, applicationName = apps.GetValueOrDefault(p.ApplicationId),
                p.Name, p.Description, p.AmountMinor, p.Currency, p.ProviderIds, p.Enabled,
                p.DefaultReturnMode, p.DefaultReturnUrl, p.NotifyUrl
            })
        }));
    }

    [HttpPost("products")]
    public Task<IActionResult> AddProduct(ProductInput input, CancellationToken ct) => SaveProduct(null, input, ct);

    [HttpPut("products/{id:int}")]
    public Task<IActionResult> EditProduct(int id, ProductInput input, CancellationToken ct) => SaveProduct(id, input, ct);

    private async Task<IActionResult> SaveProduct(int? id, ProductInput input, CancellationToken ct)
    {
        if (await Version(ct) is not int version) return NotFound();
        var product = id == null ? new PaymentProduct { PublicId = "prod_" + Guid.NewGuid().ToString("N")[..16] }
            : await db.PaymentProducts.SingleOrDefaultAsync(p => p.Id == id, ct);
        if (product == null) return NotFound();
        var error = await ValidateProduct(input, ct);
        if (error != null) return UnprocessableEntity(JSONResult.ResponseError(error));
        product.ApplicationId = input.ApplicationId;
        product.Name = input.Name.Trim();
        product.Description = (input.Description ?? "").Trim();
        product.AmountMinor = input.AmountMinor;
        product.Currency = input.Currency;
        product.ProviderIds = input.ProviderIds.Distinct().ToArray();
        product.Enabled = input.Enabled;
        product.DefaultReturnMode = input.DefaultReturnMode;
        product.DefaultReturnUrl = (input.DefaultReturnUrl ?? "").Trim();
        product.NotifyUrl = (input.NotifyUrl ?? "").Trim();
        product.UpdatedAt = DateTime.UtcNow;
        if (id == null) db.PaymentProducts.Add(product);
        if (await Version(ct) != version) return Conflict();
        await db.SaveChangesAsync(ct);
        return Ok(JSONResult.ResponseOk(new { product.Id, product.PublicId }));
    }

    [HttpDelete("products/{id:int}")]
    public async Task<IActionResult> DeleteProduct(int id, CancellationToken ct)
    {
        if (await Version(ct) == null) return NotFound();
        if (await PaymentBindingService.OpenOrders(db).AnyAsync(o => o.ProductId == id, ct))
            return Conflict(JSONResult.ResponseError("存在未结束的订单"));
        var deleted = await db.PaymentProducts.Where(p => p.Id == id).ExecuteDeleteAsync(ct);
        return deleted == 0 ? NotFound() : Ok(JSONResult.ResponseOk());
    }

    private async Task<string?> ValidateProduct(ProductInput input, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(input.Name) || input.Name.Length > 160 || (input.Description ?? "").Length > 1000
            || input.AmountMinor is <= 0 or > PaymentOrderService.MaxAmount || !PaymentOrderService.IsCurrency(input.Currency)
            || input.ProviderIds is not { Length: > 0 } || !PaymentOrderService.IsReturnMode(input.DefaultReturnMode)
            || !orders.IsPublicUrl(input.DefaultReturnUrl, out var returnUrl, allowEmpty: input.DefaultReturnMode == PaymentOrderService.CenterResult)
            || !orders.IsPublicUrl(input.NotifyUrl, out var notifyUrl, allowEmpty: input.DefaultReturnMode == PaymentOrderService.AppTicket))
            return "商品信息、金额或地址无效";
        if (input.DefaultReturnMode == PaymentOrderService.AppTicket && returnUrl.Length == 0)
            return "票据返回模式需要默认回调地址";
        if (input.DefaultReturnMode == PaymentOrderService.CenterResult && notifyUrl.Length == 0)
            return "结果页返回模式需要通知地址";
        var owner = await db.Application.AsNoTracking().SingleOrDefaultAsync(a => a.Id == input.ApplicationId, ct);
        if (owner == null) return "应用不存在";
        if (returnUrl.Length > 0 && !PaymentOrderService.IsAllowedReturnUrl(owner, returnUrl))
            return "默认回调地址未在应用回调地址中登记";
        foreach (var providerId in input.ProviderIds.Distinct())
        {
            try
            {
                var provider = await orders.ResolveProvider(providerId, input.ApplicationId, ct);
                if (!PaymentOrderService.SupportsAmount(provider.SubType, input.Currency, input.AmountMinor))
                    return "支付方式不支持该金额或币种";
            }
            catch (PaymentOrderException ex) { return ex.Message; }
        }
        return null;
    }

    [HttpGet("events")]
    public async Task<IActionResult> Events(CancellationToken ct)
    {
        if (await Version(ct) is not int version) return NotFound();
        var items = await (from e in db.PaymentEvents
                           join a in db.Application on e.ApplicationId equals a.Id into apps
                           from app in apps.DefaultIfEmpty()
                           orderby e.Id descending
                            select new { e.Id, e.Channel, providerName = db.Provider.Where(p => p.Id == e.ProviderId).Select(p => p.Name).FirstOrDefault() ?? "—",
                               applicationName = app.Name ?? "—", e.EventId, e.EventType, e.TransactionId, e.ReceivedAt })
            .Take(100).ToListAsync(ct);
        return Ok(JSONResult.ResponseOk(new { version, items }));
    }

    [HttpGet("orders")]
    public async Task<IActionResult> Orders(int page = 1, int pageSize = 20, string? status = null,
        string? search = null, int? applicationId = null, CancellationToken ct = default)
    {
        var version = await Version(ct);
        if (version == null) return NotFound();
        if (page < 1 || pageSize is < 1 or > 100) return BadRequest(JSONResult.ResponseError("分页参数无效"));
        var query = db.PaymentOrders.AsNoTracking().AsQueryable();
        if (!string.IsNullOrWhiteSpace(status)) query = query.Where(o => o.Status == status);
        if (applicationId is > 0) query = query.Where(o => o.ApplicationId == applicationId);
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim().Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
            var pattern = "%" + term + "%";
            query = query.Where(o => EF.Functions.ILike(o.OrderNo, pattern)
                || (o.AppOrderNo != null && EF.Functions.ILike(o.AppOrderNo, pattern))
                || (o.BuyerId != null && EF.Functions.ILike(o.BuyerId, pattern))
                || (o.TransactionId != null && EF.Functions.ILike(o.TransactionId, pattern))
                || EF.Functions.ILike(o.Subject, pattern));
        }
        var total = await query.CountAsync(ct);
        var items = await query.OrderByDescending(o => o.CreatedAt).ThenBy(o => o.OrderNo)
            .Skip((page - 1) * pageSize).Take(pageSize)
            .Select(o => new
            {
                o.OrderNo, o.AppOrderNo, o.ApplicationId, o.BuyerId, o.TransactionId,
                applicationName = db.Application.Where(a => a.Id == o.ApplicationId).Select(a => a.Name).FirstOrDefault(),
                o.Mode, o.Subject, o.AmountMinor, o.Currency, o.Status, o.ProviderId,
                providerName = db.Provider.Where(p => p.Id == o.ProviderId).Select(p => p.Name).FirstOrDefault(),
                channel = o.ProviderChannel, o.PaidAt, o.CreatedAt, o.UpdatedAt
            }).ToListAsync(ct);
        return Ok(JSONResult.ResponseOk(new { version, total, items }));
    }

    [AllowAnonymous]
    [HttpPost("notify/{channel}/{callbackId:guid}")]
    [EnableRateLimiting("payment-notify")]
    [RequestSizeLimit(256 * 1024)]
    public async Task<IActionResult> Notify(string channel, Guid callbackId, CancellationToken ct)
    {
        if (!module.Installed || !PaymentModule.KnownChannel(channel)) return NotFound();
        // Existing bindings keep receiving late, signed notifications after the console is disabled.
        var binding = await (from b in db.PaymentBindings join p in db.Provider on b.ProviderId equals p.Id
                             where b.CallbackId == callbackId && p.Type == "Payment" && p.SubType == channel
                             select new { b.ApplicationId, b.ProviderId, p.PaymentInstance, p.PaymentSettings, p.PaymentMerchant }).SingleOrDefaultAsync(ct);
        if (binding?.PaymentInstance == null) return NotFound();
        var (status, notice) = await module.VerifyAsync(channel, binding.PaymentInstance.Value, binding.PaymentSettings, Request, ct);
        if (status != 200) return StatusCode(status);
        if (notice == null || (binding.PaymentMerchant != null && binding.PaymentMerchant != notice.Merchant)
            || string.IsNullOrWhiteSpace(notice.EventId) || string.IsNullOrWhiteSpace(notice.Merchant)
            || string.IsNullOrWhiteSpace(notice.EventType)) return BadRequest();
        var paymentEvent = new PaymentEvent
        {
            ApplicationId = binding.ApplicationId, ProviderId = binding.ProviderId, Channel = channel, Merchant = notice.Merchant,
            EventId = notice.EventId, EventType = notice.EventType, TransactionId = notice.TransactionId ?? ""
        };
        if (notice.EventType.Contains("refund", StringComparison.OrdinalIgnoreCase)
            || notice.EventType.Contains("dispute", StringComparison.OrdinalIgnoreCase))
            logger?.LogWarning("Refund/dispute notification recorded for order reference {Reference}: {EventType}",
                notice.Reference, notice.EventType);
        var order = notice.Paid == true && !string.IsNullOrWhiteSpace(notice.Reference)
            ? await db.PaymentOrders.SingleOrDefaultAsync(o => o.ApplicationId == binding.ApplicationId
                && o.ProviderId == binding.ProviderId && (o.OrderNo == notice.Reference || o.ProviderReference == notice.Reference), ct)
            : null;
        try
        {
            if (order != null && notice.AmountMinor == order.AmountMinor
                && string.Equals(notice.Currency, order.Currency, StringComparison.OrdinalIgnoreCase))
                await orders.MarkPaidAsync(order, notice.TransactionId, ct, paymentEvent);
            else
            {
                if (notice.Paid == true) logger?.LogWarning("Unmatched payment notification {EventId}", notice.EventId);
                db.PaymentEvents.Add(paymentEvent);
                await db.SaveChangesAsync(ct);
            }
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { ConstraintName: "ix_payment_events_channel_merchant_event_id" })
        {
            // ACK a duplicate only after the first delivery has committed.
        }
        return channel == "Alipay" ? Content("success", "text/plain") : NoContent();
    }
}
