extern alias PaymentAdapters;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;
using Adapters = PaymentAdapters::Provider;
using Alipay = PaymentAdapters::Alipay;
using WeChatPay = PaymentAdapters::WeChatPay;
using Create = PaymentAdapters::CreateRequest;

namespace AuthCenter.Tests;

public sealed class PaymentAdapterTests : IDisposable
{
    private const string ApiKey = "0123456789abcdef0123456789abcdef";
    private readonly RSA merchant = RSA.Create(2048);
    private readonly RSA platform = RSA.Create(2048);
    private static readonly Create Order = new("po_123456", 1234, "CNY", "茶 & Coffee",
        "https://shop.example/return?token=abc", "https://shop.example/notify", PayerClientIp: "::ffff:192.0.2.8");

    public void Dispose()
    {
        merchant.Dispose();
        platform.Dispose();
    }

    private Dictionary<string, string?> Settings(string channel, string? mode = null)
    {
        var settings = new Dictionary<string, string?>
        {
            ["AppId"] = "app123",
            ["PrivateKey"] = merchant.ExportPkcs8PrivateKeyPem(),
            ["PublicKey"] = platform.ExportSubjectPublicKeyInfoPem()
        };
        if (mode != null) settings.Add("Mode", mode);
        if (channel == "Alipay") settings.Add("SellerId", "123");
        else
        {
            settings.Add("MerchantId", "123");
            settings.Add("MerchantSerialNo", "ABC123");
            settings.Add("PublicKeyId", "PUB_KEY_ID_123");
            settings.Add("ApiV3Key", ApiKey);
        }
        return settings;
    }

    private IConfiguration Config(string channel, string? mode = null) =>
        new ConfigurationBuilder().AddInMemoryCollection(Settings(channel, mode)).Build();

    private sealed class Gateway(Func<HttpRequestMessage, Task<HttpResponseMessage>> handle) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => handle(request);
    }

    private string Sign(string value) => Convert.ToBase64String(platform.SignData(
        Encoding.UTF8.GetBytes(value), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

    private void CheckSignature(string value, string signature) => Assert.True(merchant.VerifyData(
        Encoding.UTF8.GetBytes(value), Convert.FromBase64String(signature), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

    [Theory]
    [InlineData("Alipay", "Page", "Precreate")]
    [InlineData("WeChatPay", "Native", "H5")]
    public async Task Settings_accept_old_and_new_modes_but_reject_unknown_modes(string channel, string original, string added)
    {
        Assert.NotNull(Adapters.FromSettings(channel, Settings(channel)));
        Assert.NotNull(Adapters.FromSettings(channel, Settings(channel, original)));
        Assert.Null(Adapters.FromSettings(channel, Settings(channel, "unknown")));
        var provider = Adapters.FromSettings(channel, Settings(channel, added));
        Assert.NotNull(provider);
        await Assert.ThrowsAsync<FormatException>(() => provider.CreateAsync(Order with { Currency = "USD" }, default).AsTask());
        if (added == "H5")
            await Assert.ThrowsAsync<FormatException>(() => provider.CreateAsync(Order with { PayerClientIp = null }, default).AsTask());
    }

    private static string Canonical(Dictionary<string, string> fields) =>
        string.Join('&', fields.OrderBy(x => x.Key, StringComparer.Ordinal).Select(x => x.Key + "=" + x.Value));

    private JsonElement CheckAlipay(string query, string method)
    {
        var fields = QueryHelpers.ParseQuery(query).ToDictionary(x => x.Key, x => x.Value.Single()!);
        Assert.True(fields.Remove("sign", out var signature));
        CheckSignature(Canonical(fields), signature);
        Assert.Equal(method, fields["method"]);
        Assert.Equal("RSA2", fields["sign_type"]);
        Assert.Equal(Order.NotifyUrl, fields["notify_url"]);
        if (method == "alipay.trade.page.pay") Assert.Equal(Order.ReturnUrl, fields["return_url"]);
        else Assert.False(fields.ContainsKey("return_url"));
        var biz = JsonElement.Parse(fields["biz_content"]);
        Assert.Equal("12.34", biz.GetProperty("total_amount").GetString());
        Assert.Equal(Order.Subject, biz.GetProperty("subject").GetString());
        Assert.Equal(Order.OrderNo, biz.GetProperty("out_trade_no").GetString());
        return biz;
    }

    private HttpResponseMessage AliResponse(string node, string raw, bool tamper = false)
    {
        var signature = Sign(tamper ? raw + " " : raw);
        return new(HttpStatusCode.OK) { Content = new StringContent($"{{\"{node}\":{raw},\"sign\":\"{signature}\"}}") };
    }

    [Fact]
    public async Task Alipay_legacy_page_and_signed_precreate_use_the_correct_product()
    {
        var page = await new Alipay(Config("Alipay")).CreateAsync(Order, default);
        var uri = new Uri(page.RedirectUrl!);
        Assert.Equal("openapi.alipay.com", uri.Host);
        Assert.Equal("FAST_INSTANT_TRADE_PAY", CheckAlipay(uri.Query, "alipay.trade.page.pay").GetProperty("product_code").GetString());

        var tamper = false;
        using var client = new HttpClient(new Gateway(async request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            var biz = CheckAlipay(request.RequestUri!.Query + "&" + await request.Content!.ReadAsStringAsync(), "alipay.trade.precreate");
            Assert.Equal("FACE_TO_FACE_PAYMENT", biz.GetProperty("product_code").GetString());
            return AliResponse("alipay_trade_precreate_response",
                """{ "code":"10000", "out_trade_no":"po_123456", "qr_code":"https://qr.alipay.com/test" }""", tamper);
        }));
        var provider = new Alipay(Config("Alipay", "Precreate"), client);
        var result = await provider.CreateAsync(Order, default);
        Assert.Equal("https://qr.alipay.com/test", result.QrCode);
        Assert.Null(result.RedirectUrl);
        tamper = true;
        await Assert.ThrowsAsync<FormatException>(() => provider.CreateAsync(Order, default).AsTask());
    }

    [Fact]
    public async Task Alipay_query_and_form_callback_require_signed_matching_fields()
    {
        var raw = """{"code":"40004","sub_code":"ACQ.TRADE_NOT_EXIST"}""";
        using var client = new HttpClient(new Gateway(_ => Task.FromResult(AliResponse("alipay_trade_query_response", raw))));
        var provider = new Alipay(Config("Alipay"), client);
        var query = new PaymentAdapters::QueryRequest(Order.OrderNo, Order.OrderNo);
        Assert.Equal("PENDING", (await provider.QueryAsync(query, default)).Status);
        raw = """{"code":"10000","out_trade_no":"po_123456","trade_no":"tx","total_amount":"12.34","trade_status":"TRADE_SUCCESS"}""";
        var result = await provider.QueryAsync(query, default);
        Assert.Equal("PAID", result.Status);
        Assert.Equal(1234, result.AmountMinor);
        await Assert.ThrowsAsync<FormatException>(() => provider.QueryAsync(query with { OrderNo = "other" }, default).AsTask());

        var fields = new Dictionary<string, string>
        {
            ["notify_id"] = "event", ["seller_id"] = "123", ["app_id"] = "app123", ["trade_no"] = "tx",
            ["out_trade_no"] = Order.OrderNo, ["trade_status"] = "TRADE_SUCCESS", ["total_amount"] = "12.34", ["subject"] = Order.Subject
        };
        async Task<byte[]> Form()
        {
            using var body = new FormUrlEncodedContent(new Dictionary<string, string>(fields)
                { ["sign_type"] = "RSA2", ["sign"] = Sign(Canonical(fields)) });
            return await body.ReadAsByteArrayAsync();
        }
        var notice = await provider.VerifyAsync(new HeaderDictionary(), await Form(), default);
        Assert.True(notice.Paid);
        Assert.Equal(1234, notice.AmountMinor);
        fields["seller_id"] = "other";
        await Assert.ThrowsAsync<FormatException>(async () => await provider.VerifyAsync(new HeaderDictionary(), await Form(), default));
    }

    private HeaderDictionary SignatureHeaders(string body, int age = 0)
    {
        var time = (DateTimeOffset.UtcNow.ToUnixTimeSeconds() - age).ToString();
        return new()
        {
            ["Wechatpay-Serial"] = "PUB_KEY_ID_123", ["Wechatpay-Nonce"] = "xyz", ["Wechatpay-Timestamp"] = time,
            ["Wechatpay-Signature"] = Sign($"{time}\nxyz\n{body}\n")
        };
    }

    private HttpResponseMessage WeChatResponse(string raw, bool tamper = false)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(raw) };
        foreach (var header in SignatureHeaders(tamper ? raw + " " : raw))
            response.Headers.Add(header.Key, header.Value.ToString());
        return response;
    }

    [Theory]
    [InlineData(null, "native")]
    [InlineData("H5", "h5")]
    public async Task WeChat_signs_exact_request_and_verifies_checkout_link(string? mode, string path)
    {
        var tamper = false;
        using var client = new HttpClient(new Gateway(async request =>
        {
            var body = await request.Content!.ReadAsStringAsync();
            Assert.Equal("/v3/pay/transactions/" + path, request.RequestUri!.PathAndQuery);
            Assert.Equal("PUB_KEY_ID_123", request.Headers.GetValues("Wechatpay-Serial").Single());
            var auth = request.Headers.GetValues("Authorization").Single().Split(' ', 2)[1].Split(',')
                .Select(x => x.Split('=', 2)).ToDictionary(x => x[0], x => x[1].Trim('"'));
            CheckSignature($"POST\n{request.RequestUri.PathAndQuery}\n{auth["timestamp"]}\n{auth["nonce_str"]}\n{body}\n", auth["signature"]);
            var json = JsonElement.Parse(body);
            Assert.Equal(1234, json.GetProperty("amount").GetProperty("total").GetInt32());
            Assert.Equal(Order.NotifyUrl, json.GetProperty("notify_url").GetString());
            if (mode == "H5")
            {
                var scene = json.GetProperty("scene_info");
                Assert.Equal("192.0.2.8", scene.GetProperty("payer_client_ip").GetString());
                Assert.Equal("Wap", scene.GetProperty("h5_info").GetProperty("type").GetString());
                return WeChatResponse("""{"h5_url":"https://wx.tenpay.com/cgi-bin/mmpayweb-bin/checkmweb?prepay_id=one"}""", tamper);
            }
            Assert.False(json.TryGetProperty("scene_info", out _));
            return WeChatResponse("""{"code_url":"weixin://wxpay/bizpayurl?pr=test"}""", tamper);
        }));
        var provider = new WeChatPay(Config("WeChatPay", mode), client);
        var result = await provider.CreateAsync(Order, default);
        if (mode == "H5")
            Assert.Equal(Order.ReturnUrl, QueryHelpers.ParseQuery(new Uri(result.RedirectUrl!).Query)["redirect_url"].Single());
        else Assert.Equal("weixin://wxpay/bizpayurl?pr=test", result.QrCode);
        tamper = true;
        await Assert.ThrowsAsync<FormatException>(() => provider.CreateAsync(Order, default).AsTask());
    }

    private const string Paid = """
        {"appid":"app123","mchid":"123","out_trade_no":"po_123456","transaction_id":"tx",
         "trade_state":"SUCCESS","amount":{"total":1234,"currency":"CNY"}}
        """;

    [Fact]
    public async Task WeChat_query_rejects_unrelated_transactions_and_unsigned_404()
    {
        string? raw = Paid;
        using var client = new HttpClient(new Gateway(_ => Task.FromResult(raw == null
            ? new HttpResponseMessage(HttpStatusCode.NotFound) : WeChatResponse(raw))));
        var provider = new WeChatPay(Config("WeChatPay"), client);
        var query = new PaymentAdapters::QueryRequest(Order.OrderNo, Order.OrderNo);
        Assert.Equal("PAID", (await provider.QueryAsync(query, default)).Status);
        foreach (var field in new[] { "app123", "123", "po_123456", "CNY" })
        {
            raw = Paid.Replace($"\"{field}\"", "\"other\"");
            await Assert.ThrowsAsync<FormatException>(() => provider.QueryAsync(query, default).AsTask());
        }
        raw = null;
        await Assert.ThrowsAsync<HttpRequestException>(() => provider.QueryAsync(query, default).AsTask());
    }

    [Fact]
    public async Task WeChat_callback_checks_signature_time_and_authenticated_ciphertext()
    {
        var provider = new WeChatPay(Config("WeChatPay"));
        var plain = Encoding.UTF8.GetBytes(Paid);
        var encrypted = new byte[plain.Length + 16];
        using var aes = new AesGcm(Encoding.UTF8.GetBytes(ApiKey), 16);
        aes.Encrypt("0123456789ab"u8, plain, encrypted.AsSpan(0, plain.Length), encrypted.AsSpan(plain.Length), "transaction"u8);
        string Body() => JsonSerializer.Serialize(new
        {
            id = "event", event_type = "TRANSACTION.SUCCESS",
            resource = new { nonce = "0123456789ab", associated_data = "transaction", algorithm = "AEAD_AES_256_GCM", ciphertext = encrypted }
        });
        var raw = Body();
        var bytes = Encoding.UTF8.GetBytes(raw);
        var notice = await provider.VerifyAsync(SignatureHeaders(raw), bytes, default);
        Assert.True(notice.Paid);
        Assert.Equal(Order.OrderNo, notice.Reference);
        Assert.Equal(Order.AmountMinor, notice.AmountMinor);
        await Assert.ThrowsAsync<FormatException>(() => provider.VerifyAsync(SignatureHeaders(raw, 600), bytes, default).AsTask());
        await Assert.ThrowsAsync<FormatException>(() => provider.VerifyAsync(SignatureHeaders(raw + " "), bytes, default).AsTask());
        encrypted[0] ^= 1;
        raw = Body();
        await Assert.ThrowsAnyAsync<CryptographicException>(() =>
            provider.VerifyAsync(SignatureHeaders(raw), Encoding.UTF8.GetBytes(raw), default).AsTask());
    }
}
