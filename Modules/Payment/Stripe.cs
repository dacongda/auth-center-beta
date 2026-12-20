using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal sealed class Stripe(IConfiguration config) : Provider("Stripe", config["AccountId"])
{
    private static readonly HttpClient Client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        Timeout = TimeSpan.FromSeconds(12), MaxResponseContentBufferSize = 131072
    };
    private readonly string secret = config["WebhookSecret"] ?? "";
    private readonly string apiKey = config["SecretKey"] ?? "";
    private readonly bool? live = bool.TryParse(config["LiveMode"], out var mode) ? mode : null;
    protected override bool HasKeys => live.HasValue && !string.IsNullOrWhiteSpace(secret) && !string.IsNullOrWhiteSpace(apiKey);

    internal override ValueTask<Notice> VerifyAsync(IHeaderDictionary headers, byte[] body, CancellationToken ct)
    {
        var parts = Header(headers, "Stripe-Signature").Split(',', StringSplitOptions.TrimEntries);
        var timestamp = parts.Single(s => s.StartsWith("t=", StringComparison.Ordinal))[2..];
        CheckTime(timestamp);
        byte[] signed = [.. Encoding.ASCII.GetBytes(timestamp + "."), .. body];
        var expected = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), signed);
        Require(parts.Any(s => s.StartsWith("v1=", StringComparison.Ordinal) && s.Length == 67
            && CryptographicOperations.FixedTimeEquals(expected, Convert.FromHexString(s[3..]))));

        var evt = Json(body);
        Require(evt.GetProperty("livemode").GetBoolean() == live);
        // Direct account endpoints are bound by their unique signing secret. Connect also signs the account ID.
        if (evt.TryGetProperty("account", out var account)) Require(account.GetString() == Merchant);
        var type = Field(evt, "type");
        Require(type.StartsWith("payment_intent.", StringComparison.Ordinal)
            || type.StartsWith("charge.", StringComparison.Ordinal) || type.StartsWith("checkout.session.", StringComparison.Ordinal));
        var obj = evt.GetProperty("data").GetProperty("object");
        var paid = type == "checkout.session.async_payment_succeeded"
            || (type == "checkout.session.completed" && Optional(obj, "payment_status") == "paid")
            || (type == "payment_intent.succeeded" && Optional(obj, "status") == "succeeded")
            // An authorized but not yet captured charge (captured=false) is not a completed payment.
            || (type == "charge.succeeded" && True(obj, "captured") && True(obj, "paid"));
        var reference = Optional(obj, "client_reference_id")
            ?? (obj.TryGetProperty("metadata", out var metadata) ? Optional(metadata, "orderNo") : null);
        // amount_total is null on events such as checkout.session.expired; treat any non-number as missing.
        var amount = Number(obj, "amount_total") ?? Number(obj, "amount_received") ?? Number(obj, "amount");
        var currency = Optional(obj, "currency");
        return new(new Notice(Field(evt, "id"), type, Field(obj, "id"), Merchant,
            reference, amount, currency, paid));
    }

    internal override async ValueTask<CreateResult> CreateAsync(CreateRequest request, CancellationToken ct)
    {
        var successUrl = request.ReturnUrl + (request.ReturnUrl.Contains('?') ? "&" : "?")
            + "session_id={CHECKOUT_SESSION_ID}";
        var form = new Dictionary<string, string>
        {
            ["mode"] = "payment",
            ["success_url"] = successUrl,
            ["cancel_url"] = request.CancelUrl ?? request.ReturnUrl,
            ["client_reference_id"] = request.OrderNo,
            ["metadata[orderNo]"] = request.OrderNo,
            ["payment_intent_data[metadata][orderNo]"] = request.OrderNo,
            ["line_items[0][price_data][currency]"] = request.Currency.ToLowerInvariant(),
            ["line_items[0][price_data][product_data][name]"] = request.Subject,
            ["line_items[0][price_data][unit_amount]"] = request.AmountMinor.ToString(CultureInfo.InvariantCulture),
            ["line_items[0][quantity]"] = "1"
        };
        using var message = new HttpRequestMessage(HttpMethod.Post, "https://api.stripe.com/v1/checkout/sessions")
        {
            Content = new FormUrlEncodedContent(form)
        };
        message.Headers.Authorization = new("Bearer", apiKey);
        message.Headers.Add("Idempotency-Key", request.OrderNo);
        using var response = await Client.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
        var root = json.RootElement;
        return new(Field(root, "id"), Field(root, "url"));
    }

    internal override async ValueTask<QueryResult> QueryAsync(QueryRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Get,
            "https://api.stripe.com/v1/checkout/sessions/" + Uri.EscapeDataString(request.Reference));
        message.Headers.Authorization = new("Bearer", apiKey);
        using var response = await Client.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
        var root = json.RootElement;
        var paymentStatus = Optional(root, "payment_status");
        var status = Optional(root, "status");
        // status=complete with payment_status=unpaid is a normal intermediate state for asynchronous
        // payment methods (SEPA, Boleto, ...); it must stay PENDING until funds settle via webhook.
        var state = paymentStatus is "paid" or "no_payment_required" ? "PAID"
            : status == "expired" ? "EXPIRED"
            : "PENDING";
        var amount = Number(root, "amount_total");
        var currency = Optional(root, "currency")?.ToUpperInvariant();
        var transaction = Optional(root, "payment_intent");
        return new(state, request.Reference, transaction, amount, currency);
    }

    private static long? Number(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number
            && value.TryGetInt64(out var number) ? number : null;

    private static bool True(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;

    private static string? Optional(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
