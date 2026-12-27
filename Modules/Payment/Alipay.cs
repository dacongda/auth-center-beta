using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

internal sealed class Alipay(IConfiguration config, HttpClient? client = null) : Provider("Alipay", config["SellerId"])
{
    private static readonly HttpClient Client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        Timeout = TimeSpan.FromSeconds(12), MaxResponseContentBufferSize = 131072
    };
    private const string Gateway = "https://openapi.alipay.com/gateway.do";
    private readonly string mode = config["Mode"] ?? "Page";
    private readonly string? appId = config["AppId"];
    private readonly RSAParameters? key = ReadPublicKey(config["PublicKey"]);
    private readonly RSAParameters? privateKey = ReadPrivateKey(config["PrivateKey"]);
    protected override bool HasKeys => mode is "Page" or "Precreate" && !string.IsNullOrWhiteSpace(appId) && key.HasValue && privateKey.HasValue;

    internal override ValueTask<Notice> VerifyAsync(IHeaderDictionary headers, byte[] body, CancellationToken ct)
    {
        using var reader = new FormReader(new UTF8Encoding(false, true).GetString(body));
        var fields = new SortedDictionary<string, string>(StringComparer.Ordinal);
        while (reader.ReadNextPair() is { } pair) Require(fields.TryAdd(pair.Key, pair.Value));
        Require(fields["sign_type"] == "RSA2");
        var signed = string.Join('&', fields.Where(p => p.Key is not ("sign" or "sign_type") && p.Value.Length > 0)
            .Select(p => $"{p.Key}={p.Value}"));
        VerifyRsa(key!.Value, Encoding.UTF8.GetBytes(signed), fields["sign"]);
        Require(fields["app_id"] == appId && fields["seller_id"] == Merchant);
        var currency = "CNY";
        var amount = fields.TryGetValue("total_amount", out var total) ? MinorAmount(total, currency) : null;
        var paid = fields.GetValueOrDefault("trade_status") is "TRADE_SUCCESS" or "TRADE_FINISHED";
        return new(new Notice(Required(fields["notify_id"]), Required(fields["trade_status"]), Required(fields["trade_no"]), Merchant,
            fields.GetValueOrDefault("out_trade_no"), amount, currency, paid));
    }

    internal override async ValueTask<CreateResult> CreateAsync(CreateRequest request, CancellationToken ct)
    {
        Require(request.Currency == "CNY" && request.AmountMinor is > 0 and <= 10_000_000_000);
        var scan = mode == "Precreate";
        var biz = new Dictionary<string, string>
        {
            ["out_trade_no"] = request.OrderNo,
            ["product_code"] = scan ? "FACE_TO_FACE_PAYMENT" : "FAST_INSTANT_TRADE_PAY",
            ["subject"] = request.Subject,
            ["total_amount"] = MajorAmount(request.AmountMinor, request.Currency)
        };
        if (scan) biz["seller_id"] = Merchant;
        var parameters = Parameters(scan ? "alipay.trade.precreate" : "alipay.trade.page.pay", biz);
        parameters["notify_url"] = request.NotifyUrl;
        if (scan)
        {
            var result = await ExecuteAsync(parameters, "alipay_trade_precreate_response", ct);
            if (Field(result, "code") != "10000") throw new HttpRequestException("Alipay precreate failed");
            Require(Field(result, "out_trade_no") == request.OrderNo);
            var qr = Field(result, "qr_code");
            Require(qr.Length <= 2000 && Uri.TryCreate(qr, UriKind.Absolute, out var uri) && uri.Scheme == "https");
            return new(request.OrderNo, QrCode: qr);
        }
        parameters["return_url"] = request.ReturnUrl;
        Sign(parameters);
        var query = string.Join('&', parameters.Select(p =>
            $"{Uri.EscapeDataString(p.Key)}={Uri.EscapeDataString(p.Value)}"));
        return new(request.OrderNo, Gateway + "?" + query);
    }

    internal override async ValueTask<QueryResult> QueryAsync(QueryRequest request, CancellationToken ct)
    {
        var parameters = Parameters("alipay.trade.query", new { out_trade_no = request.OrderNo });
        var result = await ExecuteAsync(parameters, "alipay_trade_query_response", ct);
        if (Field(result, "code") != "10000")
        {
            // A page or QR code can be shown before the buyer creates a trade.
            if (Optional(result, "sub_code") == "ACQ.TRADE_NOT_EXIST")
                return new("PENDING", request.OrderNo, null, null, "CNY");
            throw new HttpRequestException("Alipay query failed");
        }
        Require(Field(result, "out_trade_no") == request.OrderNo);
        if (result.TryGetProperty("seller_id", out var seller)) Require(seller.GetString() == Merchant);
        var state = Field(result, "trade_status") switch
        {
            "TRADE_SUCCESS" or "TRADE_FINISHED" => "PAID",
            "TRADE_CLOSED" => "FAILED",
            _ => "PENDING"
        };
        var transaction = Optional(result, "trade_no");
        var amount = MinorAmount(Optional(result, "total_amount"), "CNY");
        if (state == "PAID") Require(!string.IsNullOrWhiteSpace(transaction) && amount > 0);
        return new(state, request.OrderNo, transaction, amount, "CNY");
    }

    private SortedDictionary<string, string> Parameters(string method, object biz) => new(StringComparer.Ordinal)
    {
        ["app_id"] = appId!,
        ["method"] = method,
        ["format"] = "JSON",
        ["charset"] = "utf-8",
        ["sign_type"] = "RSA2",
        ["timestamp"] = DateTimeOffset.UtcNow.ToOffset(TimeSpan.FromHours(8))
            .ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
        ["version"] = "1.0",
        ["biz_content"] = JsonSerializer.Serialize(biz)
    };

    private async Task<JsonElement> ExecuteAsync(SortedDictionary<string, string> parameters, string node, CancellationToken ct)
    {
        Sign(parameters);
        using var form = new FormUrlEncodedContent(parameters.Where(p => p.Key != "charset"));
        using var response = await (client ?? Client).PostAsync(Gateway + "?charset=utf-8", form, ct);
        response.EnsureSuccessStatusCode();
        var root = Json(await response.Content.ReadAsByteArrayAsync(ct));
        var result = root.GetProperty(node);
        Require(result.ValueKind == JsonValueKind.Object);
        // Signatures cover the original JSON, including escaping and whitespace.
        VerifyRsa(key!.Value, Encoding.UTF8.GetBytes(result.GetRawText()), Field(root, "sign"));
        return result;
    }

    private void Sign(SortedDictionary<string, string> parameters)
    {
        var content = string.Join('&', parameters.Where(p => p.Value.Length > 0).Select(p => $"{p.Key}={p.Value}"));
        parameters["sign"] = SignRsa(privateKey!.Value, Encoding.UTF8.GetBytes(content));
    }

    private static string? Optional(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
