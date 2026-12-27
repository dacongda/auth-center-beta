using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal sealed record Notice(string EventId, string EventType, string TransactionId, string Merchant,
    string? Reference = null, long? AmountMinor = null, string? Currency = null, bool Paid = false);

internal sealed record CreateRequest(string OrderNo, long AmountMinor, string Currency,
    string Subject, string ReturnUrl, string NotifyUrl, string? CancelUrl = null, string? PayerClientIp = null);
internal sealed record CreateResult(string Reference, string? RedirectUrl = null, string? QrCode = null);
internal sealed record QueryRequest(string Reference, string OrderNo);
internal sealed record QueryResult(string Status, string? Reference = null, string? TransactionId = null,
    long? AmountMinor = null, string? Currency = null);

internal abstract class Provider(string channel, string? merchant)
{
    internal string Channel { get; } = channel;
    internal string Merchant { get; } = merchant ?? "";
    internal bool Configured => !string.IsNullOrWhiteSpace(Merchant) && HasKeys;
    protected abstract bool HasKeys { get; }
    internal abstract ValueTask<Notice> VerifyAsync(IHeaderDictionary headers, byte[] body, CancellationToken ct);
    internal virtual ValueTask<CreateResult> CreateAsync(CreateRequest request, CancellationToken ct) =>
        throw new NotSupportedException();
    internal virtual ValueTask<QueryResult> QueryAsync(QueryRequest request, CancellationToken ct) =>
        throw new NotSupportedException();
    internal virtual ValueTask<QueryResult> ConfirmAsync(QueryRequest request, CancellationToken ct) =>
        QueryAsync(request, ct);

    internal static Provider? FromSettings(string channel, Dictionary<string, string?> settings)
    {
        string[] fields = channel switch
        {
            "PayPal" => ["MerchantId", "WebhookId", "ClientId", "ClientSecret", "Environment"],
            "Alipay" => ["SellerId", "AppId", "PublicKey", "PrivateKey"],
            "Stripe" => ["AccountId", "WebhookSecret", "LiveMode", "SecretKey"],
            "WeChatPay" => ["MerchantId", "AppId", "PublicKeyId", "PublicKey", "ApiV3Key", "MerchantSerialNo", "PrivateKey"],
            _ => []
        };
        // Keep sealed settings from before mode selection readable.
        if (channel is "Alipay" or "WeChatPay" && settings.ContainsKey("Mode"))
            fields = [.. fields, "Mode"];
        if (settings.Count != fields.Length || fields.Any(field =>
        {
            if (!settings.TryGetValue(field, out var value) || string.IsNullOrWhiteSpace(value) || value.Length > 8192)
                return true;
            // PEM keys contain spaces and line breaks (or literal \n escapes). Allow normal whitespace
            // for key fields, but reject NUL and all other non-whitespace control characters everywhere.
            if (field is "PublicKey" or "PrivateKey")
                return value.Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t'));
            return value.Any(c => char.IsWhiteSpace(c) || char.IsControl(c));
        })) return null;
        if (channel == "Stripe")
        {
            if (settings["WebhookSecret"] is not { Length: > 6 } secret
                || !secret.StartsWith("whsec_", StringComparison.Ordinal)) return null;
            if (!bool.TryParse(settings["LiveMode"], out var live)) return null;
            var apiKey = settings["SecretKey"]!;
            var liveKey = apiKey.StartsWith("sk_live_", StringComparison.Ordinal)
                || apiKey.StartsWith("rk_live_", StringComparison.Ordinal);
            var testKey = apiKey.StartsWith("sk_test_", StringComparison.Ordinal)
                || apiKey.StartsWith("rk_test_", StringComparison.Ordinal);
            if (live ? !liveKey : !testKey) return null;
        }

        var config = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
        Provider? provider = channel switch
        {
            "PayPal" => new PayPal(config),
            "Alipay" => new Alipay(config),
            "Stripe" => new Stripe(config),
            "WeChatPay" => new WeChatPay(config),
            _ => null
        };
        return provider is { Configured: true, Merchant.Length: <= 128 }
            && provider.Merchant.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.') ? provider : null;
    }

    protected static void Require(bool valid)
    {
        if (!valid) throw new FormatException();
    }

    protected static string Required(string? value) =>
        string.IsNullOrWhiteSpace(value) ? throw new FormatException() : value;

    protected static string Header(IHeaderDictionary headers, string key) =>
        headers[key].Count == 1 ? Required(headers[key][0]) : throw new FormatException();

    protected static JsonElement Json(byte[] bytes) =>
        JsonElement.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });

    protected static string Field(JsonElement obj, string name) => Required(obj.GetProperty(name).GetString());

    protected static void CheckTime(string timestamp)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Require(long.TryParse(timestamp, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            && seconds >= now - 300 && seconds <= now + 300);
    }

    protected static RSAParameters? ReadPublicKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return null;
        try
        {
            using var rsa = RSA.Create();
            if (key.Contains("BEGIN PUBLIC KEY") || key.Contains("BEGIN RSA PUBLIC KEY"))
                rsa.ImportFromPem(key.Replace("\\n", "\n"));
            else
            {
                var bytes = Convert.FromBase64String(key.Trim());
                rsa.ImportSubjectPublicKeyInfo(bytes, out var read);
                if (read != bytes.Length) return null;
            }
            return rsa.KeySize >= 2048 ? rsa.ExportParameters(false) : null;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or FormatException) { return null; }
    }

    protected static RSAParameters? ReadPrivateKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return null;
        try
        {
            using var rsa = RSA.Create();
            if (key.Contains("BEGIN PRIVATE KEY") || key.Contains("BEGIN RSA PRIVATE KEY"))
                rsa.ImportFromPem(key.Replace("\\n", "\n"));
            else
            {
                var bytes = Convert.FromBase64String(key.Trim());
                rsa.ImportPkcs8PrivateKey(bytes, out var read);
                if (read != bytes.Length) return null;
            }
            return rsa.KeySize >= 2048 ? rsa.ExportParameters(true) : null;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or FormatException) { return null; }
    }

    protected static void VerifyRsa(RSAParameters key, byte[] data, string signature)
    {
        using var rsa = RSA.Create(key);
        Require(rsa.VerifyData(data, Convert.FromBase64String(signature), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    protected static string SignRsa(RSAParameters key, byte[] data)
    {
        using var rsa = RSA.Create(key);
        return Convert.ToBase64String(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    protected static int CurrencyExponent(string currency) => currency.ToUpperInvariant() switch
    {
        "JPY" or "KRW" or "VND" or "CLP" or "ISK" or "PYG" or "RWF" or "UGX" or "XOF" or "XAF"
            or "BIF" or "DJF" or "GNF" or "KMF" or "VUV" => 0,
        "BHD" or "IQD" or "JOD" or "KWD" or "LYD" or "OMR" or "TND" => 3,
        _ => 2
    };

    protected static string MajorAmount(long minor, string currency)
    {
        var exponent = CurrencyExponent(currency);
        var scale = 1m;
        for (var i = 0; i < exponent; i++) scale *= 10;
        return (minor / scale).ToString("F" + exponent, CultureInfo.InvariantCulture);
    }

    // Channel descriptions have their own limits (PayPal 127 characters, WeChat Pay 127 UTF-8
    // bytes). Truncate at the adapter boundary instead of rejecting or lengthening the core contract.
    protected static string TruncateRunes(string value, int maxRunes)
    {
        if (maxRunes <= 0 || value.Length == 0) return "";
        var builder = new StringBuilder(value.Length);
        var count = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (count >= maxRunes) break;
            builder.Append(rune.ToString());
            count++;
        }
        return builder.ToString();
    }

    protected static string TruncateUtf8Bytes(string value, int maxBytes)
    {
        if (maxBytes <= 0 || value.Length == 0) return "";
        if (Encoding.UTF8.GetByteCount(value) <= maxBytes) return value;
        var builder = new StringBuilder(value.Length);
        var used = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            var size = rune.Utf8SequenceLength;
            if (used + size > maxBytes) break;
            builder.Append(rune.ToString());
            used += size;
        }
        return builder.ToString();
    }

    protected static long? MinorAmount(string? value, string currency)
    {
        if (string.IsNullOrEmpty(value)) return null;
        // No leading sign, thousands separators, whitespace or exponent notation.
        if (!decimal.TryParse(value, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var major)
            || major < 0) return null;
        var exponent = CurrencyExponent(currency);
        var dot = value.IndexOf('.');
        // Reject precision finer than the currency exponent instead of silently truncating it.
        if (dot >= 0 && value.Length - dot - 1 > exponent) return null;
        var scale = 1m;
        for (var i = 0; i < exponent; i++) scale *= 10m;
        try
        {
            var minor = major * scale;
            if (minor != decimal.Truncate(minor)) return null;
            return checked((long)decimal.Truncate(minor));
        }
        catch (OverflowException) { return null; }
    }
}
