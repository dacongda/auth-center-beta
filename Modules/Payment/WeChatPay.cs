using System.Security.Cryptography;
using System.Net;
using System.Text;
using System.Text.Json;

internal sealed class WeChatPay(IConfiguration config, HttpClient? client = null) : Provider("WeChatPay", config["MerchantId"])
{
    private static readonly HttpClient Client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        Timeout = TimeSpan.FromSeconds(12), MaxResponseContentBufferSize = 131072
    };
    private readonly string mode = config["Mode"] ?? "Native";
    private readonly string? appId = config["AppId"];
    private readonly string? keyId = config["PublicKeyId"];
    private readonly RSAParameters? key = ReadPublicKey(config["PublicKey"]);
    private readonly RSAParameters? privateKey = ReadPrivateKey(config["PrivateKey"]);
    private readonly string? merchantSerial = config["MerchantSerialNo"];
    private readonly byte[] apiKey = Encoding.UTF8.GetBytes(config["ApiV3Key"] ?? "");
    protected override bool HasKeys => mode is "Native" or "H5" && !string.IsNullOrWhiteSpace(appId) && !string.IsNullOrWhiteSpace(keyId)
        && key.HasValue && privateKey.HasValue && apiKey.Length == 32 && !string.IsNullOrWhiteSpace(merchantSerial);

    internal override ValueTask<Notice> VerifyAsync(IHeaderDictionary headers, byte[] body, CancellationToken ct)
    {
        Require(Header(headers, "Wechatpay-Serial") == keyId);
        if (headers.ContainsKey("Wechatpay-Signature-Type"))
            Require(Header(headers, "Wechatpay-Signature-Type") == "WECHATPAY2-SHA256-RSA2048");
        var timestamp = Header(headers, "Wechatpay-Timestamp");
        CheckTime(timestamp);
        var prefix = Encoding.UTF8.GetBytes($"{timestamp}\n{Header(headers, "Wechatpay-Nonce")}\n");
        VerifyRsa(key!.Value, [.. prefix, .. body, (byte)'\n'], Header(headers, "Wechatpay-Signature"));

        var evt = Json(body);
        var resource = evt.GetProperty("resource");
        Require(Field(resource, "algorithm") == "AEAD_AES_256_GCM");
        var nonce = Encoding.UTF8.GetBytes(Field(resource, "nonce"));
        var aad = Encoding.UTF8.GetBytes(resource.TryGetProperty("associated_data", out var data) ? data.GetString() ?? "" : "");
        var encrypted = Convert.FromBase64String(Field(resource, "ciphertext"));
        const int tagSize = 16;
        Require(nonce.Length == 12 && encrypted.Length > tagSize);
        var plain = new byte[encrypted.Length - tagSize];
        using var aes = new AesGcm(apiKey, tagSize);
        aes.Decrypt(nonce, encrypted.AsSpan(0, plain.Length), encrypted.AsSpan(plain.Length), plain, aad);
        var transaction = Json(plain);
        Require(Field(transaction, "appid") == appId && Field(transaction, "mchid") == Merchant);
        var eventType = Field(evt, "event_type");
        var state = transaction.TryGetProperty("trade_state", out var tradeState) ? tradeState.GetString() : null;
        long? amount = null;
        string? currency = null;
        if (transaction.TryGetProperty("amount", out var amountValue))
        {
            if (amountValue.TryGetProperty("total", out var total)) amount = total.GetInt64();
            currency = Optional(amountValue, "currency");
        }
        var reference = Optional(transaction, "out_trade_no");
        return new(new Notice(Field(evt, "id"), eventType, Field(transaction, "transaction_id"), Merchant,
            reference, amount, currency, eventType == "TRANSACTION.SUCCESS" && state == "SUCCESS"));
    }

    internal override async ValueTask<CreateResult> CreateAsync(CreateRequest request, CancellationToken ct)
    {
        Require(request.Currency == "CNY" && request.AmountMinor is > 0 and <= int.MaxValue);
        var h5 = mode == "H5";
        var path = h5 ? "/v3/pay/transactions/h5" : "/v3/pay/transactions/native";
        var payload = new Dictionary<string, object?>
        {
            ["appid"] = appId,
            ["mchid"] = Merchant,
            ["description"] = TruncateUtf8Bytes(request.Subject, 127),
            ["out_trade_no"] = request.OrderNo,
            ["notify_url"] = request.NotifyUrl,
            ["amount"] = new { total = request.AmountMinor, currency = request.Currency }
        };
        if (h5)
        {
            Require(IPAddress.TryParse(request.PayerClientIp, out var ip));
            payload["scene_info"] = new
            {
                payer_client_ip = ip!.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString(),
                h5_info = new { type = "Wap" }
            };
        }
        var body = JsonSerializer.Serialize(payload);
        using var message = Request(HttpMethod.Post, path, body);
        using var response = await (client ?? Client).SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
        var bytes = await response.Content.ReadAsByteArrayAsync(ct);
        VerifyResponse(response, bytes);
        var result = Json(bytes);
        if (h5)
        {
            var link = Field(result, "h5_url");
            Require(Uri.TryCreate(link, UriKind.Absolute, out var uri) && uri.Scheme == "https"
                && uri.Host == "wx.tenpay.com" && uri.IsDefaultPort && uri.UserInfo == "" && uri.Fragment == "");
            return new(request.OrderNo, Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(
                link, "redirect_url", request.ReturnUrl));
        }
        var qr = Field(result, "code_url");
        Require(qr.StartsWith("weixin://wxpay/", StringComparison.Ordinal) && qr.Length <= 2000);
        return new(request.OrderNo, QrCode: qr);
    }

    internal override async ValueTask<QueryResult> QueryAsync(QueryRequest request, CancellationToken ct)
    {
        var path = $"/v3/pay/transactions/out-trade-no/{Uri.EscapeDataString(request.OrderNo)}?mchid={Uri.EscapeDataString(Merchant)}";
        using var message = Request(HttpMethod.Get, path, "");
        using var response = await (client ?? Client).SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
        var bytes = await response.Content.ReadAsByteArrayAsync(ct);
        VerifyResponse(response, bytes);
        var root = Json(bytes);
        Require(Field(root, "appid") == appId && Field(root, "mchid") == Merchant
            && Field(root, "out_trade_no") == request.OrderNo);
        var tradeState = Optional(root, "trade_state");
        var state = tradeState == "SUCCESS" ? "PAID"
            : tradeState is "CLOSED" or "REVOKED" or "PAYERROR" or "REFUND" ? "FAILED" : "PENDING";
        long? amount = null;
        string? currency = null;
        if (root.TryGetProperty("amount", out var amountValue))
        {
            if (amountValue.TryGetProperty("total", out var total)) amount = total.GetInt64();
            currency = Optional(amountValue, "currency");
        }
        var transaction = Optional(root, "transaction_id");
        if (state == "PAID") Require(!string.IsNullOrWhiteSpace(transaction) && amount > 0 && currency == "CNY");
        return new(state, request.OrderNo, transaction, amount, currency);
    }

    private HttpRequestMessage Request(HttpMethod method, string path, string body)
    {
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var content = $"{method.Method}\n{path}\n{timestamp}\n{nonce}\n{body}\n";
        var signature = SignRsa(privateKey!.Value, Encoding.UTF8.GetBytes(content));
        var message = new HttpRequestMessage(method, "https://api.mch.weixin.qq.com" + path);
        message.Headers.Add("Wechatpay-Serial", keyId);
        message.Headers.TryAddWithoutValidation("Accept", "application/json");
        message.Headers.TryAddWithoutValidation("User-Agent", "AuthCenter-Payment/4.0");
        if (method == HttpMethod.Post) message.Content = new StringContent(body, Encoding.UTF8, "application/json");
        message.Headers.TryAddWithoutValidation("Authorization",
            $"WECHATPAY2-SHA256-RSA2048 mchid=\"{Merchant}\",nonce_str=\"{nonce}\",timestamp=\"{timestamp}\",serial_no=\"{merchantSerial}\",signature=\"{signature}\"");
        return message;
    }

    private void VerifyResponse(HttpResponseMessage response, byte[] body)
    {
        // Fail closed: every signed response must carry the expected key ID and all signing headers.
        Require(response.Headers.TryGetValues("Wechatpay-Serial", out var serials)
            && serials.Count() == 1 && serials.First() == keyId);
        if (response.Headers.TryGetValues("Wechatpay-Signature-Type", out var signatureTypes))
            Require(signatureTypes.Count() == 1 && signatureTypes.First() == "WECHATPAY2-SHA256-RSA2048");
        Require(response.Headers.TryGetValues("Wechatpay-Timestamp", out var timestamps) && timestamps.Count() == 1);
        var timestamp = timestamps!.First();
        CheckTime(timestamp);
        Require(response.Headers.TryGetValues("Wechatpay-Nonce", out var nonces) && nonces.Count() == 1);
        Require(response.Headers.TryGetValues("Wechatpay-Signature", out var signatures) && signatures.Count() == 1);
        var prefix = Encoding.UTF8.GetBytes($"{timestamp}\n{nonces!.First()}\n");
        VerifyRsa(key!.Value, [.. prefix, .. body, (byte)'\n'], signatures!.First());
    }

    private static string? Optional(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
