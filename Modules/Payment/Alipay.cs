using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

internal sealed class Alipay(IConfiguration config) : Provider("Alipay", config["SellerId"])
{
    private static readonly HttpClient Client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        Timeout = TimeSpan.FromSeconds(12), MaxResponseContentBufferSize = 131072
    };
    private const string Gateway = "https://openapi.alipay.com/gateway.do";
    private readonly string? appId = config["AppId"];
    private readonly RSAParameters? key = ReadPublicKey(config["PublicKey"]);
    private readonly RSAParameters? privateKey = ReadPrivateKey(config["PrivateKey"]);
    protected override bool HasKeys => !string.IsNullOrWhiteSpace(appId) && key.HasValue && privateKey.HasValue;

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

    internal override ValueTask<CreateResult> CreateAsync(CreateRequest request, CancellationToken ct)
    {
        Require(string.Equals(request.Currency, "CNY", StringComparison.Ordinal));
        var biz = new SortedDictionary<string, string>
        {
            ["out_trade_no"] = request.OrderNo,
            ["product_code"] = "FAST_INSTANT_TRADE_PAY",
            ["subject"] = request.Subject,
            ["total_amount"] = MajorAmount(request.AmountMinor, request.Currency)
        };
        var parameters = new SortedDictionary<string, string>
        {
            ["app_id"] = appId!,
            ["method"] = "alipay.trade.page.pay",
            ["format"] = "JSON",
            ["charset"] = "utf-8",
            ["sign_type"] = "RSA2",
            ["timestamp"] = Timestamp(),
            ["version"] = "1.0",
            ["notify_url"] = request.NotifyUrl,
            ["return_url"] = request.ReturnUrl,
            ["biz_content"] = JsonSerializer.Serialize(biz)
        };
        var sign = Sign(parameters);
        var query = string.Join('&', parameters.Select(p =>
            $"{Uri.EscapeDataString(p.Key)}={Uri.EscapeDataString(p.Value)}"))
            + "&sign=" + Uri.EscapeDataString(sign);
        return ValueTask.FromResult(new CreateResult(request.OrderNo, Gateway + "?" + query));
    }

    internal override async ValueTask<QueryResult> QueryAsync(QueryRequest request, CancellationToken ct)
    {
        var parameters = new SortedDictionary<string, string>
        {
            ["app_id"] = appId!,
            ["method"] = "alipay.trade.query",
            ["format"] = "JSON",
            ["charset"] = "utf-8",
            ["sign_type"] = "RSA2",
            ["timestamp"] = Timestamp(),
            ["version"] = "1.0",
            ["biz_content"] = JsonSerializer.Serialize(new { out_trade_no = request.OrderNo })
        };
        parameters["sign"] = Sign(parameters);
        var query = string.Join('&', parameters.Select(p =>
            $"{Uri.EscapeDataString(p.Key)}={Uri.EscapeDataString(p.Value)}"));
        using var response = await Client.GetAsync(Gateway + "?" + query, ct);
        response.EnsureSuccessStatusCode();
        var raw = Encoding.UTF8.GetString(await response.Content.ReadAsByteArrayAsync(ct));
        using var json = JsonDocument.Parse(raw, new JsonDocumentOptions { AllowDuplicateProperties = false });
        var root = json.RootElement;
        if (!root.TryGetProperty("alipay_trade_query_response", out var result) || result.ValueKind != JsonValueKind.Object)
            throw new FormatException();
        var sign = root.TryGetProperty("sign", out var signValue) && signValue.ValueKind == JsonValueKind.String
            ? signValue.GetString() : null;
        Require(!string.IsNullOrEmpty(sign));
        VerifyRsa(key!.Value, Encoding.UTF8.GetBytes(RawProperty(raw, "alipay_trade_query_response")), sign!);
        var code = Optional(result, "code");
        if (code is "ACQ.TRADE_NOT_EXIST" or "ACQ.TRADE_CLOSED")
            return new("EXPIRED", request.OrderNo, null, null, "CNY");
        if (code != "10000") return new("PENDING", request.OrderNo, null, null, "CNY");
        var tradeStatus = Optional(result, "trade_status");
        var state = tradeStatus is "TRADE_SUCCESS" or "TRADE_FINISHED" ? "PAID"
            : tradeStatus == "TRADE_CLOSED" ? "FAILED" : "PENDING";
        var currency = "CNY";
        return new(state, Optional(result, "out_trade_no"), Optional(result, "trade_no"),
            MinorAmount(Optional(result, "total_amount"), currency), currency);
    }

    private string Sign(SortedDictionary<string, string> parameters)
    {
        var content = string.Join('&', parameters.Where(p => p.Key != "sign" && p.Value.Length > 0)
            .Select(p => $"{p.Key}={p.Value}"));
        return SignRsa(privateKey!.Value, Encoding.UTF8.GetBytes(content));
    }

    private static string? Optional(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string Timestamp() =>
        DateTimeOffset.UtcNow.ToOffset(TimeSpan.FromHours(8)).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    private static string RawProperty(string json, string name)
    {
        var i = 0;
        SkipWhitespace(json, ref i);
        if (i >= json.Length || json[i] != '{') throw new FormatException();
        i++;
        while (true)
        {
            SkipWhitespace(json, ref i);
            if (i < json.Length && json[i] == '}') break;
            var property = ReadString(json, ref i);
            SkipWhitespace(json, ref i);
            if (i >= json.Length || json[i] != ':') throw new FormatException();
            i++;
            SkipWhitespace(json, ref i);
            var start = i;
            SkipValue(json, ref i);
            if (property == name) return json[start..i];
            SkipWhitespace(json, ref i);
            if (i < json.Length && json[i] == ',') { i++; continue; }
            if (i < json.Length && json[i] == '}') break;
            throw new FormatException();
        }
        throw new FormatException();
    }

    private static void SkipWhitespace(string json, ref int i)
    {
        while (i < json.Length && char.IsWhiteSpace(json[i])) i++;
    }

    private static string ReadString(string json, ref int i)
    {
        if (i >= json.Length || json[i] != '"') throw new FormatException();
        var start = i;
        SkipString(json, ref i);
        return JsonSerializer.Deserialize<string>(json[start..i]) ?? throw new FormatException();
    }

    private static void SkipString(string json, ref int i)
    {
        if (i >= json.Length || json[i] != '"') throw new FormatException();
        i++;
        while (i < json.Length)
        {
            var c = json[i++];
            if (c == '\\')
            {
                if (i >= json.Length) throw new FormatException();
                i++;
            }
            else if (c == '"') return;
        }
        throw new FormatException();
    }

    private static void SkipValue(string json, ref int i)
    {
        if (i >= json.Length) throw new FormatException();
        if (json[i] == '"') { SkipString(json, ref i); return; }
        if (json[i] is '{' or '[')
        {
            var depth = 0;
            while (i < json.Length)
            {
                var c = json[i];
                if (c == '"') { SkipString(json, ref i); continue; }
                if (c is '{' or '[') depth++;
                else if (c is '}' or ']')
                {
                    depth--;
                    i++;
                    if (depth == 0) return;
                    continue;
                }
                i++;
            }
            throw new FormatException();
        }
        var start = i;
        while (i < json.Length && json[i] is not (',' or '}' or ']') && !char.IsWhiteSpace(json[i])) i++;
        if (i == start) throw new FormatException();
    }
}
