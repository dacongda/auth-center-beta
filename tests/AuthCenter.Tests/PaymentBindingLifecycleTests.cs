using AuthCenter.Controllers;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using System.Net;
using System.Text.Json;
using Xunit;
using static AuthCenter.Tests.OrganizationDatabaseTests;

namespace AuthCenter.Tests;

public sealed class PaymentBindingLifecycleTests
{
    private sealed class Health : HttpMessageHandler, IHttpClientFactory
    {
        public bool Online { get; set; }
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.True(Online, "Ordinary edits and unbinding must not call the payment service");
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("payment-v4") };
            response.Headers.Add("X-Module-Contract", "payment-v4");
            return Task.FromResult(response);
        }
    }

    private static async Task<ApplicationController> Seed(AuthCenterDbContext db, Health health)
    {
        db.Database.Migrate();
        db.FeatureChanges.Add(new FeatureChange { Key = PaymentModule.Key, Version = 1, Enabled = true, ActorId = "admin", Reason = "test" });
        db.Group.Add(new Group { Id = 11, Name = "organization" });
        foreach (var id in new[] { 101, 102 })
            db.Application.Add(new Application { Id = id, Name = $"app{id}", ClientId = $"client{id}", ClientSecret = "secret",
                CertId = 1, Scopes = ["openid"], GroupIds = id == 101 ? [11] : [], LoginFormSetting = new() });
        db.Provider.Add(new Provider { Id = 50, Name = "stripe", Type = "Payment", SubType = "Stripe", PaymentSettings = "sealed" });
        db.PaymentBindings.Add(new PaymentBinding { ApplicationId = 101, ProviderId = 50 });
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Modules:Payment:Endpoint"] = "http://payment:8080" }).Build();
        var admin = await db.User.AsNoTracking().Include(u => u.Group).SingleAsync(u => u.Id == "admin");
        return new ApplicationController(db, new PaymentModule(config, health)) { ControllerContext = ConsoleFor(admin) };
    }

    [PostgresFact]
    public Task In_flight_orders_reserve_the_callback_until_rebinding_is_safe() => InSchema(async db =>
    {
        using var health = new Health();
        var apps = await Seed(db, health);
        var original = await db.PaymentBindings.AsNoTracking().SingleAsync();
        db.PaymentOrders.Add(new PaymentOrder { OrderNo = "order", ApplicationId = 101, ProviderId = 50, Mode = "APP", Currency = "CNY" });
        await db.SaveChangesAsync();
        async Task<int?> Owner()
        {
            var options = JsonSerializer.SerializeToElement((await apps.Options()).data, JsonSerializerOptions.Web);
            return options.GetProperty("providers").EnumerateArray().Single(p => p.GetProperty("id").GetInt32() == 50)
                .GetProperty("boundApplicationId").Deserialize<int?>();
        }
        async Task<int> Bind(int id, bool bind)
        {
            db.ChangeTracker.Clear();
            var app = Assert.IsType<Application>((await apps.Get(id)).data);
            app.ProviderItems = bind ? [new ProviderItem { ProviderId = 50, Type = "Payment" }] : [];
            return (await apps.Update(app)).code;
        }

        Assert.Equal(0, await Bind(101, false));
        var disabled = await db.PaymentBindings.AsNoTracking().SingleAsync();
        Assert.False(disabled.IsActive);
        Assert.Equal(original.CallbackId, disabled.CallbackId);
        health.Online = true;
        Assert.Equal(101, await Owner());
        Assert.NotEqual(0, await Bind(102, true));
        Assert.Equal(0, await Bind(101, true));
        Assert.Equal(original.CallbackId, (await db.PaymentBindings.AsNoTracking().SingleAsync()).CallbackId);
        await db.PaymentOrders.ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, PaymentOrderService.Paying));
        Assert.Equal(0, await Bind(101, false));
        Assert.Equal(101, await Owner());
        Assert.NotEqual(0, (await apps.Delete(101)).code);
        await db.PaymentOrders.ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, PaymentOrderService.Paid));
        Assert.Null(await Owner());
        Assert.Equal(0, await Bind(102, true));
        var next = await db.PaymentBindings.AsNoTracking().SingleAsync();
        Assert.Equal(102, next.ApplicationId);
        Assert.NotEqual(original.CallbackId, next.CallbackId);
        Assert.Equal(0, (await apps.Delete(101)).code);
        Assert.Equal(0, await Bind(102, false));
        Assert.False(await db.PaymentBindings.AnyAsync());
    });

    [PostgresFact]
    public Task Delete_protects_live_dependencies_but_not_exhausted_notifications_or_old_bindings() => InSchema(async db =>
    {
        using var health = new Health();
        var apps = await Seed(db, health);
        Assert.NotEqual(0, (await apps.Delete(101)).code);
        db.PaymentProducts.Add(new PaymentProduct { PublicId = "product", ApplicationId = 101, ProviderIds = [50], Enabled = true });
        await db.SaveChangesAsync();
        var app = Assert.IsType<Application>((await apps.Get(101)).data);
        app.ProviderItems.Clear();
        Assert.NotEqual(0, (await apps.Update(app)).code);
        db.ChangeTracker.Clear();
        Assert.True((await db.PaymentBindings.AsNoTracking().SingleAsync()).IsActive);
        await db.PaymentBindings.ExecuteUpdateAsync(s => s.SetProperty(b => b.IsActive, false));
        await db.PaymentProducts.ExecuteUpdateAsync(s => s.SetProperty(p => p.Enabled, false));
        Assert.NotEqual(0, (await apps.Delete(101)).code);
        await db.PaymentProducts.ExecuteDeleteAsync();
        db.PaymentNotifications.Add(new PaymentNotification { ApplicationId = 101, OrderNo = "paid", EventId = "evt", Url = "https://app.example/notify",
            Attempts = PaymentWebhookDispatcher.MaxAttempts - 1, NextAttemptAt = DateTime.UtcNow.AddHours(1) });
        await db.SaveChangesAsync();
        Assert.NotEqual(0, (await apps.Delete(101)).code);
        await db.PaymentNotifications.ExecuteUpdateAsync(s => s.SetProperty(n => n.Attempts, PaymentWebhookDispatcher.MaxAttempts));
        db.PaymentTickets.Add(new PaymentTicket { ApplicationId = 101, OrderNo = "paid", TicketHash = "hash", ExpiresAt = DateTime.UtcNow.AddMinutes(5) });
        await db.SaveChangesAsync();
        Assert.NotEqual(0, (await apps.Delete(101)).code);
        await db.PaymentTickets.ExecuteUpdateAsync(s => s.SetProperty(t => t.ExpiresAt, DateTime.UtcNow.AddMinutes(-1)));
        Assert.Equal(0, (await apps.Delete(101)).code);
        Assert.False(await db.PaymentBindings.AnyAsync());
        Assert.True(await db.PaymentNotifications.AnyAsync());
    });

    [PostgresFact]
    public Task Offline_and_organization_edits_preserve_platform_bindings() => InSchema(async db =>
    {
        using var health = new Health();
        var apps = await Seed(db, health);
        var app = Assert.IsType<Application>((await apps.Get(101)).data);
        app.Name = "offline";
        Assert.Equal(0, (await apps.Update(app)).code);
        db.ChangeTracker.Clear();
        var org = await db.Group.AsNoTracking().SingleAsync(g => g.Id == 11);
        apps.ControllerContext = ConsoleFor(new User { Id = "manager", Group = org, GroupId = org.Id, IsAdmin = true });
        Assert.DoesNotContain("stripe", JsonSerializer.Serialize((await apps.Options()).data));
        var scoped = Assert.IsType<Application>((await apps.Get(101)).data);
        Assert.Equal("offline", scoped.Name);
        Assert.Empty(scoped.ProviderItems);
        Assert.Equal(0, (await apps.Update(scoped)).code);
        scoped.ProviderItems.Add(new ProviderItem { ProviderId = 50, Type = "Payment" });
        Assert.NotEqual(0, (await apps.Update(scoped)).code);
        Assert.NotEqual(0, (await apps.Delete(102)).code);
        Assert.True((await db.PaymentBindings.AsNoTracking().SingleAsync()).IsActive);
    });
}
