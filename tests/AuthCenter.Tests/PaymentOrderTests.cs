using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.Controllers;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using System.Text.Json;
using System.Net;
using System.Text;
using Xunit;
using static AuthCenter.Tests.OrganizationDatabaseTests;

namespace AuthCenter.Tests;

public sealed class PaymentOrderTests
{
    private sealed class Channels : HttpMessageHandler, IHttpClientFactory
    {
        public PaymentModule.Notification? Notice { get; set; }
        public List<JsonElement> H5Requests { get; } = [];
        public string QueryStatus { get; set; } = "PAID";
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            var body = path.StartsWith("/create/")
                ? """{"reference":"cs_test","redirectUrl":"https://pay.example/out","qrCode":null}"""
                : path.StartsWith("/query/") || path.StartsWith("/confirm/")
                    ? $$"""{"status":"{{QueryStatus}}","reference":"cs_test","transactionId":"txn_1","amountMinor":1000,"currency":"CNY"}"""
                    : path == "/health" ? "payment-v4"
                    : """[{"channel":"Stripe","merchant":"acct_1","configured":true}]""";
            if (path.StartsWith("/verify/")) body = JsonSerializer.Serialize(Notice);
            if (path.StartsWith("/create/WeChatPay/"))
            {
                var create = JsonElement.Parse(await request.Content!.ReadAsByteArrayAsync(cancellationToken)).GetProperty("create");
                H5Requests.Add(create);
                body = JsonSerializer.Serialize(new
                {
                    reference = create.GetProperty("orderNo").GetString(),
                    redirectUrl = $"https://wx.tenpay.com/pay?prepay_id={H5Requests.Count}"
                });
            }
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8,
                    path == "/health" ? "text/plain" : "application/json")
            };
            response.Headers.Add("X-Module-Contract", "payment-v4");
            return response;
        }
    }

    private static PaymentOrderService Service(AuthCenterDbContext db, Channels channels)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Modules:Payment:Endpoint"] = "http://payment:8080",
            ["Modules:Payment:PublicUrl"] = "http://localhost:5195"
        }).Build();
        return new(db, new PaymentModule(config, channels), config, new PaymentWebhookQueue(),
            new PaymentSessions(db, new EphemeralDataProtectionProvider()));
    }

    [PostgresFact]
    public Task Two_modes_issue_tokens_tickets_and_record_paid_once() => InSchema(async db =>
    {
        db.Database.Migrate();
        var app = new Application { Id = 100, Name = "pay-app", ClientId = "pay-client", ClientSecret = "secret",
            CertId = 1, Scopes = ["openid"], LoginFormSetting = new(), LoginMethods = [new("password", "")],
            ProviderItems = [], GroupIds = [], RedirectUrls = ["https://app.example/*"] };
        var provider = new Provider { Id = 50, Name = "stripe", Type = "Payment", SubType = "Stripe",
            PaymentInstance = Guid.NewGuid(), PaymentSettings = "sealed", PaymentMerchant = "acct_1" };
        db.Application.Add(app);
        db.Provider.Add(provider);
        db.PaymentBindings.Add(new PaymentBinding { ProviderId = 50, ApplicationId = 100 });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        using var channels = new Channels();
        var orders = Service(db, channels);
        var appRow = await db.Application.AsNoTracking().SingleAsync(a => a.Id == 100);

        // Mode 1: application defines the item and polls/syncs the order.
        var appOrder = await orders.CreateAppOrder(appRow, "order-1", 1000, "CNY", "Coffee", "", 50,
            "https://app.example/done", "https://app.example/notify", default);
        Assert.True(appOrder.OrderNo.Length <= 32);
        await Assert.ThrowsAsync<PaymentOrderException>(() => orders.CreateAppOrder(appRow, "order-1", 2000, "CNY",
            "Coffee", "", 50, "https://app.example/done", "https://app.example/notify", default));
        await Assert.ThrowsAsync<PaymentOrderException>(() => orders.CreateAppOrder(appRow, "order-bad", 1000, "CNY",
            "Coffee", "", 50, "https://evil.example/done", "https://app.example/notify", default));
        var token = orders.Sessions.CheckoutToken(appOrder);
        var retry = await orders.CreateAppOrder(appRow, "order-1", 1000, "CNY", "Coffee", "", 50,
            "https://app.example/done", "https://app.example/notify", default);
        Assert.Equal(token, orders.Sessions.CheckoutToken(retry));
        Assert.NotEqual(token, retry.CheckoutToken);
        var found = await orders.Sessions.FindCheckoutAsync(token, default);
        Assert.Same(appOrder, found);
        var (createStatus, createResult) = await orders.PayAsync(appOrder, token, null, default);
        Assert.Equal(200, createStatus);
        Assert.Equal("https://pay.example/out", createResult!.RedirectUrl);
        Assert.Equal("PAYING", appOrder.Status);
        await orders.SyncOrderAsync(appOrder, true, default);
        Assert.Equal("PAID", appOrder.Status);
        Assert.Equal("txn_1", appOrder.TransactionId);
        var notification = await db.PaymentNotifications.SingleAsync(n => n.OrderNo == appOrder.OrderNo);
        Assert.Equal("https://app.example/notify", notification.Url);
        Assert.Contains("payment.succeeded", notification.Payload);
        Assert.Contains("\"transactionId\":\"txn_1\"", notification.Payload);
        await orders.MarkPaidAsync(appOrder, null, default);
        Assert.Equal(1, await db.PaymentNotifications.CountAsync());
        Assert.Equal(1, await db.PaymentOrders.CountAsync(o => o.Status == "PAID"));

        // Mode 2: product price is snapshotted; paid orders issue read-only tickets.
        var product = new PaymentProduct { Id = 3, PublicId = "prod_1", ApplicationId = 100, Name = "Plan",
            Description = "", AmountMinor = 1000, Currency = "CNY", ProviderIds = [50], Enabled = true,
            DefaultReturnMode = "APP_TICKET", DefaultReturnUrl = "https://app.example/back",
            NotifyUrl = "https://app.example/notify" };
        db.PaymentProducts.Add(product);
        await db.SaveChangesAsync();
        var productOrder = await orders.CreateProductOrder(product, 50, null, null, null, 100, "p-1", "state-1", default);
        Assert.Equal(1000, productOrder.AmountMinor);
        product.AmountMinor = 2000;
        await db.SaveChangesAsync();
        Assert.Equal(1000, productOrder.AmountMinor);
        Assert.Equal(200, (await orders.PayAsync(productOrder, orders.Sessions.CheckoutToken(productOrder), 50, default)).Status);
        await orders.SyncOrderAsync(productOrder, true, default);
        var ticket = await orders.Sessions.TicketAsync(productOrder, default);
        var ticketOrder = await orders.Sessions.FindTicketAsync(ticket, 100, default);
        Assert.Equal(productOrder.OrderNo, ticketOrder!.OrderNo);
        Assert.Equal(ticket, await orders.Sessions.TicketAsync(productOrder, default));
        Assert.Equal(1, await db.PaymentTickets.CountAsync());
        Assert.Null(await orders.Sessions.FindTicketAsync(ticket, 101, default));
        var productNotification = await db.PaymentNotifications.SingleAsync(n => n.OrderNo == productOrder.OrderNo);
        Assert.Contains("\"productPublicId\":\"prod_1\"", productNotification.Payload);
        Assert.Contains("\"transactionId\":\"txn_1\"", productNotification.Payload);
        Assert.Equal("APP_TICKET", productOrder.ReturnMode);
        Assert.Equal("state-1", productOrder.State);
        await Assert.ThrowsAsync<PaymentOrderException>(() => orders.CreateProductOrder(product, 999, null, null, null, 100, "p-2", null, default));
    });

    [PostgresFact]
    public Task WeChat_H5_reissues_only_the_link_and_keeps_the_order_and_provider() => InSchema(async db =>
    {
        db.Database.Migrate();
        var app = await db.Application.AsNoTracking().FirstAsync();
        db.Provider.Add(new Provider { Id = 50, Name = "wx", Type = "Payment", SubType = "WeChatPay",
            PaymentInstance = Guid.NewGuid(), PaymentSettings = "sealed", PaymentMerchant = "123" });
        db.PaymentBindings.Add(new PaymentBinding { ProviderId = 50, ApplicationId = app.Id });
        await db.SaveChangesAsync();
        using var channels = new Channels();
        var orders = Service(db, channels);
        await Assert.ThrowsAsync<PaymentOrderException>(() => orders.CreateAppOrder(app, "usd", 1000, "USD", "Coffee",
            "", 50, "", "", default));
        var order = await orders.CreateAppOrder(app, "h5", 1000, "CNY", "Coffee", "", 50, "", "", default);
        var token = orders.Sessions.CheckoutToken(order);
        foreach (var ip in new[] { "192.0.2.8", "192.0.2.9" })
        {
            var (status, link) = await orders.PayAsync(order, token, 50, default, ip);
            Assert.Equal(200, status);
            Assert.Equal($"https://wx.tenpay.com/pay?prepay_id={channels.H5Requests.Count}", link!.RedirectUrl);
            Assert.Equal(ip, channels.H5Requests.Last().GetProperty("payerClientIp").GetString());
            Assert.Equal(order.OrderNo, order.ProviderReference);
            Assert.Null(order.ProviderRedirectUrl);
            Assert.Equal("PAYING", order.Status);
        }
        Assert.Equal(2, channels.H5Requests.Count);
        Assert.Single(await db.PaymentOrders.ToListAsync());
        await Assert.ThrowsAsync<PaymentOrderException>(() => orders.PayAsync(order, token, 51, default, "192.0.2.8"));
        await orders.MarkPaidAsync(order, "tx", default);
        Assert.Null((await orders.PayAsync(order, token, 50, default, "192.0.2.8")).Result!.RedirectUrl);
        Assert.Equal(2, channels.H5Requests.Count);
    });

    [PostgresFact]
    public Task Channel_notifications_match_order_amount_and_currency_and_ack_duplicates_once() => InSchema(async db =>
    {
        db.Database.Migrate();
        var app = await db.Application.AsNoTracking().FirstAsync();
        using var channels = new Channels();
        var orders = Service(db, channels);
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Modules:Payment:Endpoint"] = "http://payment:8080" }).Build();
        var controller = new PaymentController(db, new PaymentModule(config, channels), config, orders)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        foreach (var channel in new[] { "Alipay", "WeChatPay" })
        {
            var id = channel == "Alipay" ? 50 : 51;
            var binding = new PaymentBinding { ProviderId = id, ApplicationId = app.Id };
            db.Provider.Add(new Provider { Id = id, Name = channel, Type = "Payment", SubType = channel,
                PaymentInstance = Guid.NewGuid(), PaymentSettings = "sealed", PaymentMerchant = "123" });
            db.PaymentBindings.Add(binding);
            await db.SaveChangesAsync();
            var order = await orders.CreateAppOrder(app, channel, 1000, "CNY", "Coffee", "", id, "",
                "https://shop.example/notify", default);
            var notice = new PaymentModule.Notification("123", "event", channel == "Alipay" ? "TRADE_SUCCESS" : "TRANSACTION.SUCCESS",
                "tx", order.OrderNo, 1000, "CNY", true);
            async Task Deliver(PaymentModule.Notification input)
            {
                channels.Notice = input;
                var response = await controller.Notify(channel, binding.CallbackId, default);
                if (channel == "Alipay") Assert.Equal("success", Assert.IsType<ContentResult>(response).Content);
                else Assert.IsType<NoContentResult>(response);
                db.ChangeTracker.Clear();
            }
            await Deliver(notice with { EventId = "amount", AmountMinor = 999 });
            await Deliver(notice with { EventId = "currency", Currency = "USD" });
            Assert.Equal("PENDING", (await db.PaymentOrders.FindAsync(order.OrderNo))!.Status);
            await Deliver(notice);
            await Deliver(notice);
            Assert.Equal("PAID", (await db.PaymentOrders.FindAsync(order.OrderNo))!.Status);
            Assert.Equal(1, await db.PaymentNotifications.CountAsync(n => n.OrderNo == order.OrderNo));
            Assert.Equal(1, await db.PaymentEvents.CountAsync(e => e.Channel == channel && e.EventId == "event"));
        }
    });
}
