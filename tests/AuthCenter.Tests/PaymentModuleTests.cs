using AuthCenter.Controllers;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using OtpNet;
using System.Net;
using System.Reflection;
using System.Text;
using Xunit;
using static AuthCenter.Tests.OrganizationDatabaseTests;

namespace AuthCenter.Tests;

public sealed class PaymentModuleTests
{
    private sealed class Catalog : HttpMessageHandler, IHttpClientFactory
    {
        public int Requests { get; private set; }
        public string Contract { get; set; } = "payment-v4";
        public HttpClient CreateClient(string name) => new(this, disposeHandler: false);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            Assert.Null(request.Headers.Authorization);
            Assert.Equal("payment", request.RequestUri!.Host);
            var health = request.RequestUri.AbsolutePath == "/health";
            var json = request.RequestUri.AbsolutePath.StartsWith("/configure/")
                ? """{"merchant":"demo","protectedSettings":"sealed"}"""
                : request.RequestUri.AbsolutePath == "/providers"
                ? """[{"channel":"Stripe","merchant":"demo","configured":true}]"""
                : """{"eventId":"evt_1","eventType":"test","merchant":"demo","transactionId":"txn_1"}""";
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(health ? Contract : json, Encoding.UTF8, health ? "text/plain" : "application/json")
            };
            response.Headers.Add("X-Module-Contract", Contract);
            return Task.FromResult(response);
        }
    }

    private static PaymentModule Module(Catalog catalog, string? url = "http://payment:8080") =>
        new(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            { ["Modules:Payment:Endpoint"] = url }).Build(), catalog);

    [Fact]
    public async Task No_implicit_install_or_fallback_to_unknown_contracts()
    {
        Assert.Equal(ManagementScope.PlatformPolicy, typeof(SystemFeaturesController).GetCustomAttribute<AuthorizeAttribute>()?.Policy);
        using var catalog = new Catalog();
        foreach (var url in new[] { null, "file:///tmp/example", "http://other:8080", "http://payment:8080/path" })
        {
            var missing = Module(catalog, url);
            Assert.False(missing.Installed);
            Assert.False(await missing.ReadyAsync(default));
        }
        var module = Module(catalog);
        Assert.Equal(0, catalog.Requests);
        Assert.True(await module.ReadyAsync(default));
        catalog.Contract = "payment-v1";
        Assert.False(await module.ReadyAsync(default));
        Assert.Null(await module.ProvidersAsync(default));
    }

    [PostgresFact]
    public Task Disabled_is_quiet_and_changes_are_atomic_versioned_and_audited() => InSchema(async db =>
    {
        db.Database.Migrate();
        var actor = await db.User.AsNoTracking().Include(x => x.Group).SingleAsync(x => x.Id == "admin");
        using var catalog = new Catalog();
        var controller = new SystemFeaturesController(db, Module(catalog)) { ControllerContext = ConsoleFor(actor) };
        var orderService = new PaymentOrderService(db, Module(catalog), new ConfigurationBuilder().Build(),
            new PaymentWebhookQueue(), new PaymentSessions(db, new EphemeralDataProtectionProvider()));
        var payments = new PaymentController(db, Module(catalog), new ConfigurationBuilder().Build(), orderService) { ControllerContext = ConsoleFor(actor) };
        async Task<SystemFeaturesController.Feature> Status(bool checkOnline = false)
        {
            var result = Assert.IsType<OkObjectResult>(await controller.List(default, checkOnline));
            return Assert.Single(Assert.IsType<SystemFeaturesController.Feature[]>(Assert.IsType<JSONResult>(result.Value).data));
        }
        Assert.False((await Status()).Enabled);
        Assert.IsType<NotFoundResult>(await payments.Providers(default));
        Assert.Equal(0, catalog.Requests);
        var disabled = await Status(true);
        Assert.True(disabled.Online);
        Assert.False(disabled.Ready);
        Assert.False(disabled.PasswordReady);
        Assert.False(disabled.TotpReady);
        var secret = KeyGeneration.GenerateRandomKey(20);
        var change = new SystemFeaturesController.Change(true, 0, "test", new Totp(secret).ComputeTotp());
        Assert.IsType<ForbidResult>(await controller.Update("payment", change, default));
        actor.PasswordIsInitial = false;
        actor.Password = BCrypt.Net.BCrypt.HashPassword("Not-an-initial-password!");
        var partial = await Status();
        Assert.True(partial.PasswordReady);
        Assert.False(partial.CanChange);
        actor.TotpSecret = Base32Encoding.ToString(secret);
        actor.EnableTotpMfa = true;
        Assert.IsType<NotFoundResult>(await controller.Update("unknown", change, default));
        Assert.IsType<BadRequestResult>(await controller.Update("payment", change with { Reason = "  " }, default));
        Assert.IsType<OkObjectResult>(await controller.Update("payment", change, default));
        Assert.True((await Status()).Ready);
        Assert.IsType<OkObjectResult>(await payments.Providers(default));
        var apps = new ApplicationController(db, Module(catalog)) { ControllerContext = ConsoleFor(actor) };
        var app = await db.Application.AsNoTracking().FirstAsync();
        var providers = new ProviderController(db) { ControllerContext = ConsoleFor(actor) };
        Assert.NotEqual(0, providers.Add(new Provider { Type = "Payment", SubType = "Stripe", Name = "stripe" }).code);
        foreach (var name in new[] { "stripe", "stripe2" })
            Assert.IsType<OkObjectResult>(await payments.Add(new(name, "", "Stripe", new() { ["WebhookSecret"] = "test" }), default));
        var stripe = await db.Provider.AsNoTracking().SingleAsync(p => p.Name == "stripe");
        Assert.Equal("sealed", stripe.PaymentSettings);
        Assert.NotEqual(0, providers.Get(stripe.Id).code);
        Assert.Equal(2, await db.Provider.CountAsync(p => p.Type == "Payment"));
        Assert.Null(stripe.ClientSecret);
        app.ProviderItems.Add(new ProviderItem { ProviderId = stripe.Id, Type = "Payment" });
        app.PaymentVersion = 1;
        db.ChangeTracker.Clear();
        Assert.Equal(0, (await apps.Update(app)).code);
        var binding = await db.PaymentBindings.SingleAsync();
        Assert.Equal(app.Id, binding.ApplicationId);
        Assert.Equal(stripe.Id, binding.ProviderId);
        Assert.IsType<ConflictObjectResult>(await payments.Delete(stripe.Id, default));
        Assert.NotEqual(0, providers.Delete(stripe.Id).code);
        Assert.Contains(Assert.IsType<Application>((await apps.Get(app.Id)).data).ProviderItems, p => p.ProviderId == stripe.Id);
        Assert.DoesNotContain((await db.Application.AsNoTracking().FirstAsync()).ProviderItems, p => p.Type == "Payment");
        Assert.IsType<NotFoundResult>(await payments.Notify("Stripe", Guid.NewGuid(), default));
        Assert.IsType<NoContentResult>(await payments.Notify("Stripe", binding.CallbackId, default));
        Assert.IsType<NoContentResult>(await payments.Notify("Stripe", binding.CallbackId, default));
        db.ChangeTracker.Clear();
        Assert.Equal(app.Id, (await db.PaymentEvents.SingleAsync()).ApplicationId);
        Assert.IsType<OkObjectResult>(await payments.Events(default));
        Assert.IsType<ConflictResult>(await controller.Update("payment", change, default));
        var disable = change with { Enabled = false, Version = 1 };
        Assert.IsType<ConflictObjectResult>(await controller.Update("payment", disable, default));
        db.ChangeTracker.Clear();
        Assert.Equal("test", (await db.FeatureChanges.SingleAsync()).Reason);
        actor.Id = "other-admin";
        controller.ControllerContext = ConsoleFor(actor);
        var before = catalog.Requests;
        Assert.IsType<OkObjectResult>(await controller.Update("payment", disable, default));
        Assert.False((await Status()).Ready);
        Assert.NotEqual(0, providers.Get(stripe.Id).code);
        Assert.IsType<NotFoundResult>(await payments.Providers(default));
        Assert.Equal(before, catalog.Requests);
        Assert.Equal(2, await db.FeatureChanges.CountAsync());
    });
}
