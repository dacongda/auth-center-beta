using System.Net;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

internal sealed class PayPal(IConfiguration config) : Provider("PayPal", config["MerchantId"])
{
    private static readonly HttpClient Client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 131072
    };
    private readonly string? webhookId = config["WebhookId"];
    private readonly string? clientId = config["ClientId"];
    private readonly string? secret = config["ClientSecret"];
    private sealed record CachedToken(string Token, DateTimeOffset ExpiresAt);
    private static readonly ConcurrentDictionary<string, CachedToken> TokenCache = new();
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> TokenGates = new();
    private readonly string? origin = config["Environment"] switch
    {
        "Sandbox" => "https://api-m.sandbox.paypal.com",
        "Live" => "https://api-m.paypal.com",
        _ => null
    };
    protected override bool HasKeys => origin is not null && !string.IsNullOrWhiteSpace(webhookId)
        && !string.IsNullOrWhiteSpace(clientId) && !string.IsNullOrWhiteSpace(secret);

    internal override async ValueTask<Notice> VerifyAsync(IHeaderDictionary headers, byte[] body, CancellationToken ct)
    {
        var cert = Header(headers, "PayPal-Cert-Url");
        var certPattern = origin == "https://api-m.sandbox.paypal.com"
            ? @"\Ahttps://api(-m)?\.sandbox\.paypal\.com/v1/notifications/certs/CERT-[a-zA-Z0-9-]+\z"
            : @"\Ahttps://api(-m)?\.paypal\.com/v1/notifications/certs/CERT-[a-zA-Z0-9-]+\z";
        Require(Regex.IsMatch(cert, certPattern) && Header(headers, "PayPal-Auth-Algo") == "SHA256withRSA");
        var evt = Json(body);
        var type = Field(evt, "event_type");
        var capture = evt.GetProperty("resource");
        Require(type.StartsWith("PAYMENT.CAPTURE.", StringComparison.Ordinal)
            && Field(capture.GetProperty("payee"), "merchant_id") == Merchant);

        using var payload = new MemoryStream();
        using (var writer = new Utf8JsonWriter(payload))
        {
            writer.WriteStartObject();
            writer.WriteString("auth_algo", "SHA256withRSA");
            writer.WriteString("cert_url", cert);
            writer.WriteString("webhook_id", webhookId);
            writer.WriteString("transmission_id", Header(headers, "PayPal-Transmission-Id"));
            writer.WriteString("transmission_time", Header(headers, "PayPal-Transmission-Time"));
            writer.WriteString("transmission_sig", Header(headers, "PayPal-Transmission-Sig"));
            writer.WritePropertyName("webhook_event");
            writer.WriteRawValue(body); // PayPal requires the original bytes, not re-serialized JSON.
            writer.WriteEndObject();
        }

        var token = await AccessTokenAsync(ct);
        using var verify = new HttpRequestMessage(HttpMethod.Post, origin + "/v1/notifications/verify-webhook-signature");
        verify.Headers.Authorization = new("Bearer", token);
        verify.Content = new ByteArrayContent(payload.ToArray());
        verify.Content.Headers.ContentType = new("application/json");
        var status = await PostAsync(verify, "verification_status", ct);
        Require(status == "SUCCESS");
        var amount = capture.TryGetProperty("amount", out var value)
            ? MinorAmount(Optional(value, "value"), Optional(value, "currency_code") ?? "USD") : null;
        var currency = capture.TryGetProperty("amount", out var amountValue) ? Optional(amountValue, "currency_code") : null;
        var reference = Optional(capture, "custom_id") ?? Optional(capture, "invoice_id")
            ?? (capture.TryGetProperty("supplementary_data", out var supplementary)
                && supplementary.TryGetProperty("related_ids", out var related) ? Optional(related, "order_id") : null);
        return new Notice(Field(evt, "id"), type, Field(capture, "id"), Merchant,
            reference, amount, currency, type == "PAYMENT.CAPTURE.COMPLETED");
    }

    internal override async ValueTask<CreateResult> CreateAsync(CreateRequest request, CancellationToken ct)
    {
        var token = await AccessTokenAsync(ct);
        var body = new
        {
            intent = "CAPTURE",
            purchase_units = new[]
            {
                new
                {
                    reference_id = request.OrderNo,
                    custom_id = request.OrderNo,
                    invoice_id = request.OrderNo,
                    description = TruncateRunes(request.Subject, 127),
                    amount = new { currency_code = request.Currency, value = MajorAmount(request.AmountMinor, request.Currency) }
                }
            },
            application_context = new
            {
                user_action = "PAY_NOW",
                return_url = request.ReturnUrl,
                cancel_url = request.CancelUrl ?? request.ReturnUrl
            }
        };
        using var message = new HttpRequestMessage(HttpMethod.Post, origin + "/v2/checkout/orders")
        {
            Content = JsonContent.Create(body)
        };
        message.Headers.Add("PayPal-Request-Id", request.OrderNo);
        message.Headers.Authorization = new("Bearer", token);
        using var response = await Client.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
        var root = json.RootElement;
        string? approve = null;
        if (root.TryGetProperty("links", out var links))
            foreach (var link in links.EnumerateArray())
                if (Optional(link, "rel") == "approve") approve = Optional(link, "href");
        return new(Required(Optional(root, "id")), Required(approve));
    }

    internal override async ValueTask<QueryResult> QueryAsync(QueryRequest request, CancellationToken ct)
    {
        try
        {
            using var json = await FetchOrderAsync(request.Reference, ct);
            return MapOrder(json.RootElement, request);
        }
        catch (HttpRequestException ex) when (ex.Message.Contains("404", StringComparison.Ordinal))
        {
            return new QueryResult("EXPIRED", request.OrderNo, request.Reference);
        }
    }

    internal override async ValueTask<QueryResult> ConfirmAsync(QueryRequest request, CancellationToken ct)
    {
        JsonDocument current;
        try { current = await FetchOrderAsync(request.Reference, ct); }
        catch (HttpRequestException ex) when (ex.Message.Contains("404", StringComparison.Ordinal))
        { return new QueryResult("EXPIRED", request.OrderNo, request.Reference); }
        using (current)
        {
        var root = current.RootElement;
        var status = Optional(root, "status") ?? "CREATED";
        var hasExpectedAmount = TryAmountField(FirstUnit(root), out var expectedAmount, out var expectedCurrency);
        // Only an order the buyer has explicitly APPROVED may be captured. CREATED,
        // PAYER_ACTION_REQUIRED and VOIDED (and already COMPLETED) orders must never POST /capture:
        // otherwise every poll burns the fixed PayPal-Request-Id on a request PayPal rejects.
        if (status != "APPROVED")
            return MapOrder(root, request);

        var token = await AccessTokenAsync(ct);
        using var message = new HttpRequestMessage(HttpMethod.Post,
            origin + "/v2/checkout/orders/" + Uri.EscapeDataString(request.Reference) + "/capture")
        {
            Content = JsonContent.Create(new { })
        };
        message.Headers.Authorization = new("Bearer", token);
        message.Headers.TryAddWithoutValidation("PayPal-Request-Id", "capture-" + request.OrderNo);
        using var response = await Client.SendAsync(message, ct);
        var bytes = await response.Content.ReadAsByteArrayAsync(ct);
        if (!response.IsSuccessStatusCode)
        {
            var detail = ErrorSummary(bytes);
            // 5xx and 429 are transient: surface them as 503 so the core treats the order as
            // Unavailable instead of swallowing the failure and letting the order expire.
            if ((int)response.StatusCode >= 500 || response.StatusCode == HttpStatusCode.TooManyRequests)
                throw new HttpRequestException(
                    $"PayPal capture failed for order {request.OrderNo} ({(int)response.StatusCode}): {detail}");
            // A business rejection (ORDER_NOT_APPROVED, ORDER_ALREADY_CAPTURED, ...) is mapped from
            // the order's real state; keep the channel error visible in the service log.
            Console.Error.WriteLine(
                $"PayPal capture rejected for order {request.OrderNo} ({(int)response.StatusCode}): {detail}");
            try
            {
                using var refreshed = await FetchOrderAsync(request.Reference, ct);
                return MapOrder(refreshed.RootElement, request,
                    hasExpectedAmount ? expectedAmount : null, hasExpectedAmount ? expectedCurrency : null);
            }
            catch (HttpRequestException ex)
            {
                throw new HttpRequestException(
                    $"PayPal capture rejected for order {request.OrderNo} ({(int)response.StatusCode}): {detail}; order re-query failed", ex);
            }
        }
        using var captured = JsonDocument.Parse(bytes);
        return MapOrder(captured.RootElement, request,
            hasExpectedAmount ? expectedAmount : null, hasExpectedAmount ? expectedCurrency : null);
        }
    }

    private async Task<JsonDocument> FetchOrderAsync(string reference, CancellationToken ct)
    {
        var token = await AccessTokenAsync(ct);
        using var message = new HttpRequestMessage(HttpMethod.Get,
            origin + "/v2/checkout/orders/" + Uri.EscapeDataString(reference));
        message.Headers.Authorization = new("Bearer", token);
        using var response = await Client.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
        return JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
    }

    private static QueryResult MapOrder(JsonElement root, QueryRequest request,
        long? expectedAmount = null, string? expectedCurrency = null)
    {
        var status = Optional(root, "status") ?? "CREATED";
        var unit = FirstUnit(root);
        var orderAmountKnown = TryAmountField(unit, out var orderAmount, out var orderCurrency);
        if (expectedAmount is not null && expectedCurrency is not null)
        {
            if (orderAmountKnown
                && (orderAmount != expectedAmount
                    || !string.Equals(orderCurrency, expectedCurrency, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("PayPal order amount changed between queries");
            if (!orderAmountKnown)
            {
                orderAmount = expectedAmount;
                orderCurrency = expectedCurrency;
                orderAmountKnown = true;
            }
        }
        JsonElement capture = default;
        var hasCapture = false;
        if (unit.ValueKind == JsonValueKind.Object && unit.TryGetProperty("payments", out var payments)
            && payments.ValueKind == JsonValueKind.Object
            && payments.TryGetProperty("captures", out var captures)
            && captures.ValueKind == JsonValueKind.Array && captures.GetArrayLength() > 0
            && captures[0].ValueKind == JsonValueKind.Object)
        {
            capture = captures[0];
            hasCapture = true;
        }
        var captureStatus = hasCapture ? Optional(capture, "status") : null;
        var captureId = hasCapture ? Optional(capture, "id") : null;
        long? resultAmount = orderAmount;
        string? resultCurrency = orderCurrency;
        string state;
        if (status == "VOIDED") state = "FAILED";
        else if (hasCapture && captureStatus == "COMPLETED")
        {
            // A COMPLETED order alone is not enough: the capture itself must be COMPLETED and its
            // amount/currency must match the order before the order may be reported as paid.
            var captureAmountKnown = TryAmountField(capture, out var captureAmount, out var captureCurrency);
            if (!captureAmountKnown || !orderAmountKnown || captureAmount != orderAmount
                || !string.Equals(captureCurrency, orderCurrency, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("PayPal capture amount or currency does not match the order");
            state = "PAID";
            resultAmount = captureAmount;
            resultCurrency = captureCurrency;
        }
        else if (hasCapture && captureStatus is "DECLINED" or "FAILED") state = "FAILED";
        // An order can report COMPLETED while the capture is still PENDING (eCheck/risk review),
        // or even with the captures array missing. Without a COMPLETED capture it stays PENDING.
        else state = "PENDING";
        return new(state, request.Reference, captureId ?? request.Reference, resultAmount, resultCurrency);
    }

    private static JsonElement FirstUnit(JsonElement root) =>
        root.TryGetProperty("purchase_units", out var units) && units.ValueKind == JsonValueKind.Array
            && units.GetArrayLength() > 0 ? units[0] : default;

    private static bool TryAmountField(JsonElement obj, out long? amount, out string? currency)
    {
        amount = null;
        currency = null;
        return obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty("amount", out var value)
            && value.ValueKind == JsonValueKind.Object && TryAmount(value, out amount, out currency);
    }

    private static bool TryAmount(JsonElement amountObject, out long? amount, out string? currency)
    {
        amount = null;
        currency = Optional(amountObject, "currency_code");
        if (string.IsNullOrWhiteSpace(currency)
            || !amountObject.TryGetProperty("value", out var value)) { currency = null; return false; }
        var parsed = MinorAmount(value.ValueKind == JsonValueKind.String ? value.GetString() : null, currency);
        if (parsed is null) { currency = null; return false; }
        amount = parsed;
        return true;
    }

    private static string ErrorSummary(byte[] body)
    {
        try
        {
            using var json = JsonDocument.Parse(body);
            var root = json.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return "unexpected error response";
            var parts = new List<string>();
            if (Optional(root, "name") is { Length: > 0 } name) parts.Add(name);
            if (Optional(root, "message") is { Length: > 0 } message) parts.Add(message);
            if (root.TryGetProperty("details", out var details) && details.ValueKind == JsonValueKind.Array)
                foreach (var detail in details.EnumerateArray())
                    if (Optional(detail, "issue") is { Length: > 0 } issue) parts.Add(issue);
            var summary = parts.Count == 0 ? "unexpected error response" : string.Join(": ", parts);
            return summary.Length <= 300 ? summary : summary[..300];
        }
        catch (JsonException) { return "unparseable error response"; }
    }

    private async Task<string> AccessTokenAsync(CancellationToken ct)
    {
        var cacheKey = $"{origin}\n{clientId}\n"
            + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret ?? "")));
        if (TokenCache.TryGetValue(cacheKey, out var cached) && cached.ExpiresAt > DateTimeOffset.UtcNow)
            return cached.Token;
        var gate = TokenGates.GetOrAdd(cacheKey, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            if (TokenCache.TryGetValue(cacheKey, out cached) && cached.ExpiresAt > DateTimeOffset.UtcNow)
                return cached.Token;
            using var auth = new HttpRequestMessage(HttpMethod.Post, origin + "/v1/oauth2/token");
            auth.Headers.Authorization = new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{secret}")));
            auth.Content = new StringContent("grant_type=client_credentials", Encoding.UTF8, "application/x-www-form-urlencoded");
            using var response = await Client.SendAsync(auth, ct);
            response.EnsureSuccessStatusCode();
            string token;
            long expiresIn = 300;
            try
            {
                using var json = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(ct));
                var root = json.RootElement;
                token = Field(root, "access_token");
                if (root.TryGetProperty("expires_in", out var expiry))
                {
                    var parsed = expiry.ValueKind == JsonValueKind.Number && expiry.TryGetInt64(out var number) ? number
                        : expiry.ValueKind == JsonValueKind.String && long.TryParse(expiry.GetString(), out var text) ? text
                        : 0;
                    if (parsed > 0) expiresIn = parsed;
                }
            }
            catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
            {
                throw new HttpRequestException();
            }
            var refreshBefore = Math.Min(60, expiresIn / 2);
            TokenCache[cacheKey] = new CachedToken(token, DateTimeOffset.UtcNow.AddSeconds(expiresIn - refreshBefore));
            return token;
        }
        finally { gate.Release(); }
    }

    private static async Task<string> PostAsync(HttpRequestMessage request, string field, CancellationToken ct)
    {
        using var response = await Client.SendAsync(request, ct);
        if (field == "verification_status" && response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity)
            throw new FormatException();
        response.EnsureSuccessStatusCode();
        try { return Field(Json(await response.Content.ReadAsByteArrayAsync(ct)), field); }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            throw new HttpRequestException();
        }
    }

    private static string? Optional(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var value)
            && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
