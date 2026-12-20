using AuthCenter.Data;
using AuthCenter.Handler;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Controllers;

[ApiController]
[Route("api/payment/app")]
[EnableRateLimiting("payment-app")]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[Authorize(AuthenticationSchemes = PaymentAppAuthenticationHandler.SchemeName, Roles = "app")]
public sealed class PaymentAppController(AuthCenterDbContext db, PaymentModule module, PaymentOrderService orders) : ControllerBase
{
    public sealed record CreateOrderRequest(string? AppOrderNo, long AmountMinor, string Currency, string Subject,
        string? Description, int ProviderId, string? ReturnUrl, string? NotifyUrl, string? BuyerId = null);
    public sealed record CheckoutSession(string ProductId, int? ProviderId, string? ReturnMode, string? ReturnUrl,
        string? NotifyUrl, string? AppOrderNo, string? State, string? BuyerId = null);
    public sealed record TicketQuery(string Ticket);
    private Application App => (Application)HttpContext.Items["application"]!;

    private IActionResult CheckoutResponse(PaymentOrder order)
    {
        var token = orders.Sessions.CheckoutToken(order);
        return Ok(JSONResult.ResponseOk(new
        {
            order.OrderNo, order.AppOrderNo, order.Status, checkoutToken = token,
            checkoutUrl = orders.CheckoutUrl(token), expiresAt = order.CheckoutTokenExpiresAt
        }));
    }

    private ObjectResult Error(int status, string message) =>
        StatusCode(status, JSONResult.ResponseError(message));

    [HttpPost("orders")]
    [RequestSizeLimit(32768)]
    public async Task<IActionResult> CreateOrder([FromBody] CreateOrderRequest input, CancellationToken ct)
    {
        if (!await module.EnabledAsync(db, ct)) return NotFound();
        try
        {
            var order = await orders.CreateAppOrder(App, input.AppOrderNo, input.AmountMinor, input.Currency,
                input.Subject, input.Description, input.ProviderId, input.ReturnUrl, input.NotifyUrl, ct, input.BuyerId);
            return CheckoutResponse(order);
        }
        catch (PaymentOrderException ex) { return Error(422, ex.Message); }
    }

    [HttpGet("orders/{orderNo}")]
    public Task<IActionResult> Order(string orderNo, CancellationToken ct) => ReadOrder(orderNo, false, ct);

    [HttpPost("orders/{orderNo}/sync")]
    [RequestSizeLimit(4096)]
    public Task<IActionResult> Sync(string orderNo, CancellationToken ct) => ReadOrder(orderNo, true, ct);

    private async Task<IActionResult> ReadOrder(string orderNo, bool confirm, CancellationToken ct)
    {
        if (!await module.EnabledAsync(db, ct)) return NotFound();
        var order = await db.PaymentOrders.SingleOrDefaultAsync(o => o.OrderNo == orderNo && o.ApplicationId == App.Id, ct);
        if (order == null) return NotFound();
        await orders.SyncOrderAsync(order, confirm, ct);
        return Ok(JSONResult.ResponseOk(OrderView(order)));
    }

    [HttpPost("tickets/query")]
    [RequestSizeLimit(4096)]
    public async Task<IActionResult> Ticket([FromBody] TicketQuery input, CancellationToken ct)
    {
        if (!await module.EnabledAsync(db, ct)) return NotFound();
        var order = await orders.Sessions.FindTicketAsync(input.Ticket, App.Id, ct);
        if (order == null) return NotFound();
        return Ok(JSONResult.ResponseOk(OrderView(order)));
    }

    [HttpPost("checkout-sessions")]
    [RequestSizeLimit(32768)]
    public async Task<IActionResult> Checkout([FromBody] CheckoutSession input, CancellationToken ct)
    {
        if (!await module.EnabledAsync(db, ct)) return NotFound();
        var product = await db.PaymentProducts.SingleOrDefaultAsync(p => p.PublicId == input.ProductId
            && p.ApplicationId == App.Id, ct);
        if (product == null) return NotFound();
        try
        {
            var order = await orders.CreateProductOrder(product, input.ProviderId, input.ReturnMode, input.ReturnUrl,
                input.NotifyUrl, App.Id, input.AppOrderNo, input.State, ct, input.BuyerId);
            return CheckoutResponse(order);
        }
        catch (PaymentOrderException ex) { return Error(422, ex.Message); }
    }

    private static object OrderView(PaymentOrder order) => new
    {
        order.OrderNo, order.AppOrderNo, order.BuyerId, order.Status,
        amountMinor = order.AmountMinor, currency = order.Currency, subject = order.Subject,
        productPublicId = order.ProductPublicId, providerId = order.ProviderId, providerChannel = order.ProviderChannel,
        transactionId = order.TransactionId, paidAt = order.PaidAt, returnMode = order.ReturnMode, state = order.State
    };
}
