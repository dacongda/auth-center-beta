using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.EntityFrameworkCore;
using System.Text.Json;

namespace AuthCenter.Services;

/// <summary>No console tokens, cookies or login credentials cross this boundary.</summary>
public sealed class PaymentModule(IConfiguration configuration, IHttpClientFactory clients)
{
    public const string Key = "payment";
    private const string Contract = "payment-v4";
    public sealed record ConfigurationResult(string Merchant, string ProtectedSettings);
    public sealed record Provider(string Channel, string Merchant, bool Configured);
    public sealed record Notification(string Merchant, string EventId, string EventType, string TransactionId,
        string? Reference, long? AmountMinor, string? Currency, bool? Paid);
    public sealed record CreateResult(string Reference, string? RedirectUrl = null, string? QrCode = null);
    public sealed record QueryResult(string Status, string? Reference, string? TransactionId, long? AmountMinor, string? Currency);
    public static bool KnownChannel(string channel) => channel is "PayPal" or "Alipay" or "Stripe" or "WeChatPay";
    private readonly Uri? _endpoint = Endpoint(configuration);
    public bool Installed => _endpoint != null;

    public static Uri? Endpoint(IConfiguration config)
    {
        if (!Uri.TryCreate(config["Modules:Payment:Endpoint"], UriKind.Absolute, out var uri)
            || uri.PathAndQuery != "/" || uri.Fragment != "" || uri.UserInfo != "") return null;
        // Plain HTTP only on loopback or the private Compose network.
        return uri.Scheme == "https" || (uri.Scheme == "http" && (uri.IsLoopback || uri.Host == "payment")) ? uri : null;
    }

    public static IQueryable<FeatureChange> Latest(AuthCenterDbContext db) => db.FeatureChanges.AsNoTracking()
        .Where(c => c.Key == Key).OrderByDescending(c => c.Version).Take(1);

    public async Task<bool> EnabledAsync(AuthCenterDbContext db, CancellationToken ct) =>
        Installed && await Latest(db).Select(c => c.Enabled).FirstOrDefaultAsync(ct);

    public async Task<bool> ReadyAsync(CancellationToken ct) => await ReadAsync("health", "text/plain", ct) == Contract;

    public async Task<Provider[]?> ProvidersAsync(CancellationToken ct)
    {
        var json = await ReadAsync("providers", "application/json", ct);
        if (json == null) return null;
        try { return JsonSerializer.Deserialize<Provider[]>(json, JsonSerializerOptions.Web); }
        catch (JsonException) { return null; }
    }

    public async Task<(int Status, ConfigurationResult? Result)> ConfigureAsync(string channel, Guid instance, Dictionary<string,string> settings, CancellationToken ct)
    {
        if (_endpoint == null || !KnownChannel(channel)) return (404, null);
        return await PostAsync<ConfigurationResult>($"configure/{channel}/{instance:N}", settings, ct);
    }

    public async Task<(int Status, Notification? Event)> VerifyAsync(string channel, Guid instance, string? protectedSettings, HttpRequest source, CancellationToken ct)
    {
        if (_endpoint == null || !KnownChannel(channel)) return (404, null);
        using var body = new MemoryStream();
        await source.Body.CopyToAsync(body, ct);
        string[] allowed = channel switch
        {
            "Stripe" => ["Stripe-Signature"],
            "WeChatPay" => ["Wechatpay-Serial", "Wechatpay-Timestamp", "Wechatpay-Nonce", "Wechatpay-Signature", "Wechatpay-Signature-Type"],
            "PayPal" => ["PayPal-Auth-Algo", "PayPal-Cert-Url", "PayPal-Transmission-Id", "PayPal-Transmission-Sig", "PayPal-Transmission-Time"],
            _ => []
        };
        var headers = allowed.Where(source.Headers.ContainsKey).ToDictionary(key => key, key => source.Headers[key].ToString());
        return await PostAsync<Notification>($"verify/{channel}/{instance:N}", new
        {
            protectedSettings = protectedSettings ?? "", body = body.ToArray(), contentType = source.ContentType ?? "", headers
        }, ct);
    }

    public async Task<(int Status, CreateResult? Result)> CreateAsync(string channel, Guid instance,
        string? protectedSettings, string orderNo, long amountMinor, string currency, string subject,
        string returnUrl, string notifyUrl, string? cancelUrl, CancellationToken ct, string? payerClientIp = null)
    {
        if (_endpoint == null || !KnownChannel(channel) || string.IsNullOrEmpty(protectedSettings)) return (404, null);
        return await PostAsync<CreateResult>($"create/{channel}/{instance:N}", new
        {
            protectedSettings,
            create = new { orderNo, amountMinor, currency, subject, returnUrl, notifyUrl, cancelUrl,
                payerClientIp = channel == "WeChatPay" ? payerClientIp : null }
        }, ct);
    }

    public async Task<(int Status, QueryResult? Result)> QueryAsync(string channel, Guid instance,
        string? protectedSettings, string reference, string orderNo, CancellationToken ct, bool confirm = false)
    {
        if (_endpoint == null || !KnownChannel(channel) || string.IsNullOrEmpty(protectedSettings)) return (404, null);
        return await PostAsync<QueryResult>($"{(confirm ? "confirm" : "query")}/{channel}/{instance:N}", new
        {
            protectedSettings,
            query = new { reference, orderNo }
        }, ct);
    }

    private async Task<(int, T?)> PostAsync<T>(string path, object data, CancellationToken ct) where T : class
    {
        try
        {
            using var client = CreateClient();
            if (path.StartsWith("verify/PayPal/") || path.StartsWith("create/") || path.StartsWith("query/") || path.StartsWith("confirm/"))
                client.Timeout = TimeSpan.FromSeconds(30);
            using var response = await client.PostAsJsonAsync(new Uri(_endpoint!, path), data, ct);
            if (!response.IsSuccessStatusCode) return ((int)response.StatusCode is >= 400 and < 500 ? 400 : 503, null);
            if (!response.Headers.TryGetValues("X-Module-Contract", out var values) || !values.SequenceEqual([Contract])) return (503, null);
            return (200, await response.Content.ReadFromJsonAsync<T>(ct));
        }
        catch (HttpRequestException) { return (503, null); }
        catch (JsonException) { return (503, null); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return (503, null); }
    }

    private async Task<string?> ReadAsync(string path, string type, CancellationToken ct)
    {
        if (_endpoint == null) return null;
        try
        {
            using var client = CreateClient();
            using var response = await client.GetAsync(new Uri(_endpoint, path), ct);
            if (response.StatusCode != System.Net.HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType != type
                || !response.Headers.TryGetValues("X-Module-Contract", out var values) || !values.SequenceEqual([Contract])) return null;
            return await response.Content.ReadAsStringAsync(ct);
        }
        catch (HttpRequestException) { return null; }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
    }

    private HttpClient CreateClient()
    {
        var client = clients.CreateClient(Key);
        var token = configuration["Modules:Payment:InternalToken"];
        if (!string.IsNullOrWhiteSpace(token))
            client.DefaultRequestHeaders.TryAddWithoutValidation("X-Payment-Internal-Token", token);
        return client;
    }
}
