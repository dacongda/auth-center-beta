using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Controllers;

[ApiController]
[AllowAnonymous]
[EnableRateLimiting("payment-public")]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[Route("api/pay")]
public sealed class PaymentStoreController(AuthCenterDbContext db, PaymentModule module, PaymentOrderService orders) : ControllerBase
{
    public sealed record ProviderChoice(int Id, string Name, string DisplayName, string Channel);
    public sealed record CreateOrderRequest(int? ProviderId);
    public sealed record PayOrder(int? ProviderId);

    private Task<bool> Enabled(CancellationToken ct) => module.EnabledAsync(db, ct);

    private static bool IsExpired(PaymentOrder order) => order.Status == PaymentOrderService.Paid
        ? order.PaidAt == null || order.PaidAt <= DateTime.UtcNow.AddMinutes(-30)
        : order.CheckoutTokenExpiresAt == null || order.CheckoutTokenExpiresAt <= DateTime.UtcNow;

    [HttpGet("products")]
    public async Task<IActionResult> Products(CancellationToken ct)
    {
        if (!await Enabled(ct)) return NotFound();
        var products = await db.PaymentProducts.AsNoTracking().Where(p => p.Enabled).OrderBy(p => p.Id).ToListAsync(ct);
        var result = new List<object>();
        foreach (var product in products) result.Add(await ProductView(product, ct));
        return Ok(JSONResult.ResponseOk(result));
    }

    [HttpGet("products/{publicId}")]
    public async Task<IActionResult> Product(string publicId, CancellationToken ct)
    {
        if (!await Enabled(ct)) return NotFound();
        var product = await db.PaymentProducts.AsNoTracking().SingleOrDefaultAsync(p => p.PublicId == publicId && p.Enabled, ct);
        return product == null ? NotFound() : Ok(JSONResult.ResponseOk(await ProductView(product, ct)));
    }

    [HttpPost("products/{publicId}/orders")]
    [RequestSizeLimit(32768)]
    public async Task<IActionResult> CreateOrder(string publicId, [FromBody] CreateOrderRequest input, CancellationToken ct)
    {
        if (!await Enabled(ct)) return NotFound();
        var product = await db.PaymentProducts.SingleOrDefaultAsync(p => p.PublicId == publicId && p.Enabled, ct);
        if (product == null) return NotFound();
        try
        {
            var order = await orders.CreateProductOrder(product, input.ProviderId, null, null, null, null, null, null, ct);
            var token = orders.Sessions.CheckoutToken(order);
            return Ok(JSONResult.ResponseOk(new { orderNo = order.OrderNo, checkoutUrl = orders.CheckoutUrl(token), expiresAt = order.CheckoutTokenExpiresAt }));
        }
        catch (PaymentOrderException ex) { return UnprocessableEntity(JSONResult.ResponseError(ex.Message)); }
    }

    [HttpGet("checkout/{token}")]
    public async Task<IActionResult> Checkout(string token, CancellationToken ct)
    {
        if (!await Enabled(ct)) return NotFound();
        var order = await orders.Sessions.FindCheckoutAsync(token, ct);
        if (order == null) return NotFound();
        await orders.SyncOrderAsync(order, false, ct);
        if (IsExpired(order)) return StatusCode(410);
        var provider = order.ProviderId == null ? null : await db.Provider.AsNoTracking().SingleOrDefaultAsync(p => p.Id == order.ProviderId, ct);
        var choices = new List<object>();
        if (order.ProviderId == null && order.ProductId != null)
        {
            var product = await db.PaymentProducts.AsNoTracking().SingleOrDefaultAsync(p => p.Id == order.ProductId, ct);
            if (product != null) choices.AddRange(await AvailableProviders(product, ct, order.Currency, order.AmountMinor));
        }
        return Ok(JSONResult.ResponseOk(new
        {
            orderNo = order.OrderNo, subject = order.Subject, description = order.Description,
            amountMinor = order.AmountMinor, currency = order.Currency, status = order.Status,
            providerId = order.ProviderId, providerName = string.IsNullOrWhiteSpace(provider?.DisplayName) ? provider?.Name : provider.DisplayName,
            providerChannel = order.ProviderChannel,
            providers = choices, redirectUrl = order.ProviderRedirectUrl, qrCode = order.ProviderQrCode,
            returnMode = order.ReturnMode, state = order.State, mode = order.Mode,
            returnUrl = order.ReturnUrl, hasReturnUrl = !string.IsNullOrWhiteSpace(order.ReturnUrl)
        }));
    }

    [HttpPost("checkout/{token}/pay")]
    [RequestSizeLimit(32768)]
    public async Task<IActionResult> Pay(string token, [FromBody] PayOrder input, CancellationToken ct)
    {
        if (!await Enabled(ct)) return NotFound();
        var order = await orders.Sessions.FindCheckoutAsync(token, ct);
        if (order == null) return NotFound();
        if (IsExpired(order))
            return StatusCode(410, JSONResult.ResponseError("支付会话已过期"));
        try
        {
            var (status, result) = await orders.PayAsync(order, token, input.ProviderId, ct, HttpContext.Connection.RemoteIpAddress?.ToString());
            if (status != 200 || result == null)
                return StatusCode(status, JSONResult.ResponseError("支付渠道暂不可用"));
            return Ok(JSONResult.ResponseOk(new
            {
                status = order.Status, redirectUrl = result.RedirectUrl, qrCode = result.QrCode, reference = result.Reference
            }));
        }
        catch (PaymentOrderException ex) { return UnprocessableEntity(JSONResult.ResponseError(ex.Message)); }
    }

    [HttpGet("checkout/{token}/result")]
    public async Task<IActionResult> Result(string token, CancellationToken ct)
    {
        var order = await orders.Sessions.FindCheckoutAsync(token, ct);
        if (order == null) return NotFound();
        var enabled = await Enabled(ct);
        if (enabled) await orders.SyncOrderAsync(order, false, ct);
        if (IsExpired(order)) return StatusCode(410);
        var redirectUrl = "";
        var notificationPending = false;
        var notificationTimedOut = false;
        if (order.Status == PaymentOrderService.Paid && order.ReturnUrl.Length > 0)
        {
            if (order.ReturnMode == PaymentOrderService.AppTicket && enabled)
            {
                var ticket = await orders.Sessions.TicketAsync(order, ct);
                redirectUrl = QueryHelpers.AddQueryString(order.ReturnUrl, "payment_ticket", ticket);
            }
            else if (order.ReturnMode == PaymentOrderService.CenterResult)
            {
                if (order.NotifyUrl.Length > 0)
                {
                    var notification = await db.PaymentNotifications.AsNoTracking()
                        .SingleOrDefaultAsync(n => n.OrderNo == order.OrderNo, ct);
                    var waiting = notification?.DeliveredAt == null;
                    notificationTimedOut = waiting && (notification?.Attempts >= PaymentWebhookDispatcher.MaxAttempts
                        || order.PaidAt + PaymentWebhookDispatcher.ReturnTimeout <= DateTime.UtcNow);
                    notificationPending = waiting && !notificationTimedOut;
                }
                if (!notificationPending) redirectUrl = QueryHelpers.AddQueryString(order.ReturnUrl, "payment_order", order.OrderNo);
            }
            if (redirectUrl.Length > 0 && !string.IsNullOrEmpty(order.State))
                redirectUrl = QueryHelpers.AddQueryString(redirectUrl, "state", order.State);
        }
        return Ok(JSONResult.ResponseOk(new
        {
            status = order.Status, paid = order.Status == PaymentOrderService.Paid,
            redirectUrl, returnMode = order.ReturnMode, paidAt = order.PaidAt,
            notificationPending, notificationTimedOut, mode = order.Mode, returnUrl = order.ReturnUrl,
            hasReturnUrl = !string.IsNullOrWhiteSpace(order.ReturnUrl)
        }));
    }

    [HttpGet("provider-return/{orderNo}")]
    public async Task<IActionResult> ProviderReturn(string orderNo, [FromQuery] string? token, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token)) return BadRequest();
        var order = await orders.Sessions.FindCheckoutAsync(token, ct);
        if (order == null || order.OrderNo != orderNo) return NotFound();
        if (await Enabled(ct)) await orders.SyncOrderAsync(order, true, ct);
        if (IsExpired(order)) return StatusCode(410);
        return Redirect("/pay/result?token=" + Uri.EscapeDataString(token));
    }

    private async Task<object> ProductView(PaymentProduct product, CancellationToken ct) => new
    {
        publicId = product.PublicId, name = product.Name, description = product.Description,
        amountMinor = product.AmountMinor, currency = product.Currency,
        defaultReturnMode = product.DefaultReturnMode, providers = await AvailableProviders(product, ct, product.Currency, product.AmountMinor)
    };

    private async Task<List<ProviderChoice>> AvailableProviders(PaymentProduct product, CancellationToken ct, string currency, long amountMinor)
    {
        var choices = await (from provider in db.Provider.AsNoTracking()
                      join binding in db.PaymentBindings.AsNoTracking() on provider.Id equals binding.ProviderId
                      where provider.Type == "Payment" && product.ProviderIds.Contains(provider.Id)
                            && provider.PaymentInstance != null && provider.PaymentSettings != null
                            && binding.ApplicationId == product.ApplicationId && binding.IsActive
                      orderby provider.Id
                      select new ProviderChoice(provider.Id, provider.Name, provider.DisplayName, provider.SubType))
            .ToListAsync(ct);
        return choices.Where(p => PaymentOrderService.SupportsAmount(p.Channel, currency, amountMinor)).ToList();
    }
}
