using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Net.Http.Headers;

const string Contract = "payment-v4";
const int MaxBytes = 256 * 1024;

var builder = WebApplication.CreateSlimBuilder(args);
// The internal envelope also carries Base64 expansion, sealed settings and signing headers.
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 512 * 1024);
builder.Services.ConfigureHttpJsonOptions(options => options.SerializerOptions.AllowDuplicateProperties = false);
builder.Services.Configure<RouteHandlerOptions>(options => options.ThrowOnBadRequest = false);
var config = builder.Configuration;
var protection = builder.Services.AddDataProtection().SetApplicationName("AuthCenter.Payment");
// Accept the same Modules:Payment:* prefix used by the core for shared settings, while keeping
// Payment__KeyDirectory / Payment__InternalToken working for existing Compose deployments.
var keyDirectory = config["Modules:Payment:KeyDirectory"];
if (string.IsNullOrWhiteSpace(keyDirectory)) keyDirectory = config["Payment:KeyDirectory"];
if (!string.IsNullOrWhiteSpace(keyDirectory))
    protection.PersistKeysToFileSystem(new DirectoryInfo(keyDirectory));

Provider[] legacy = [
    new PayPal(config.GetSection("PayPal")), new Alipay(config.GetSection("Alipay")),
    new Stripe(config.GetSection("Stripe")), new WeChatPay(config.GetSection("WeChatPay"))
];
var app = builder.Build();

app.Use(async (context, next) =>
{
    context.Response.Headers["X-Module-Contract"] = Contract;
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers.XContentTypeOptions = "nosniff";
    // Health probes (container HEALTHCHECK / orchestrator livenessProbe) must work without the
    // shared internal token and without embedding it in a command line. /health only returns the
    // constant contract string, so it is safe to exempt; every other path still requires the token.
    var isHealth = HttpMethods.IsGet(context.Request.Method)
        && string.Equals(context.Request.Path.Value, "/health", StringComparison.OrdinalIgnoreCase);
    var internalToken = config["Modules:Payment:InternalToken"];
    if (string.IsNullOrWhiteSpace(internalToken)) internalToken = config["Payment:InternalToken"];
    if (!isHealth
        && !string.IsNullOrWhiteSpace(internalToken)
        && !CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(Encoding.UTF8.GetBytes(context.Request.Headers["X-Payment-Internal-Token"].ToString())),
            SHA256.HashData(Encoding.UTF8.GetBytes(internalToken))))
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return;
    }
    await next(context);
});

app.MapGet("/health", () => Results.Text(Contract));
app.MapGet("/providers", () => legacy.Select(p => new { p.Channel, p.Configured, p.Merchant }));
app.MapPost("/configure/{channel}/{instance:guid}", (string channel, Guid instance,
    Dictionary<string, string?> settings, IDataProtectionProvider keys) =>
{
    if (!legacy.Any(p => p.Channel == channel)) return Results.NotFound();
    var provider = Provider.FromSettings(channel, settings);
    if (instance == Guid.Empty || provider is null) return Results.BadRequest();
    try
    {
        var protectedSettings = Protector(keys, channel, instance).Protect(JsonSerializer.Serialize(settings));
        return Results.Ok(new { provider.Merchant, protectedSettings });
    }
    catch (CryptographicException) { return Results.StatusCode(503); }
});

app.MapPost("/verify/{channel}/{instance:guid}", async (string channel, Guid instance,
    VerifyRequest request, IDataProtectionProvider keys, CancellationToken ct) =>
{
    var provider = legacy.FirstOrDefault(p => p.Channel == channel);
    if (provider is null) return Results.NotFound();
    if (instance == Guid.Empty || request.Body is null || request.Headers is null || request.ProtectedSettings is null)
        return Results.BadRequest();
    if (request.Body.Length > MaxBytes) return Results.StatusCode(413);
    var expected = channel == "Alipay" ? "application/x-www-form-urlencoded" : "application/json";
    if (!MediaTypeHeaderValue.TryParse(request.ContentType, out var type)
        || !type.MediaType.Equals(expected, StringComparison.OrdinalIgnoreCase)
        || (type.Charset.HasValue && !type.Charset.Equals("utf-8", StringComparison.OrdinalIgnoreCase)))
        return Results.StatusCode(415);

    try
    {
        // Only an explicit empty string selects the pre-migration environment settings.
        if (request.ProtectedSettings.Length != 0)
        {
            var json = Protector(keys, channel, instance).Unprotect(request.ProtectedSettings);
            var settings = JsonSerializer.Deserialize<Dictionary<string, string?>>(json);
            if (settings is null || (provider = Provider.FromSettings(channel, settings)) is null) return Results.BadRequest();
        }
        if (!provider.Configured) return Results.StatusCode(503);
        var headers = new HeaderDictionary();
        foreach (var (name, value) in request.Headers)
            if (value is null || !headers.TryAdd(name, value)) return Results.BadRequest();
        var notice = await provider.VerifyAsync(headers, request.Body, ct);
        return Results.Ok(notice);
    }
    catch (Exception e) when (e is FormatException or CryptographicException or JsonException
        or KeyNotFoundException or InvalidOperationException or InvalidDataException or DecoderFallbackException)
    {
        return Results.BadRequest();
    }
    catch (Exception e) when (e is HttpRequestException or OperationCanceledException)
    {
        return Results.StatusCode(503);
    }
});

app.MapPost("/create/{channel}/{instance:guid}", async (string channel, Guid instance,
    PaymentRequest request, IDataProtectionProvider keys, CancellationToken ct) =>
{
    var (provider, error) = Resolve(channel, instance, request.ProtectedSettings, keys);
    if (error != null) return error;
    if (!provider!.Configured) return Results.StatusCode(503);
    try
    {
        var result = await provider.CreateAsync(request.Create!, ct);
        return Results.Ok(result);
    }
    catch (Exception e) when (e is HttpRequestException or OperationCanceledException or JsonException or InvalidOperationException)
    {
        return Results.StatusCode(503);
    }
    catch (Exception e) when (e is FormatException or KeyNotFoundException or CryptographicException)
    {
        return Results.BadRequest();
    }
});

app.MapPost("/query/{channel}/{instance:guid}", async (string channel, Guid instance,
    PaymentRequest request, IDataProtectionProvider keys, CancellationToken ct) =>
{
    var (provider, error) = Resolve(channel, instance, request.ProtectedSettings, keys);
    if (error != null) return error;
    if (!provider!.Configured) return Results.StatusCode(503);
    try
    {
        return Results.Ok(await provider.QueryAsync(request.Query!, ct));
    }
    catch (Exception e) when (e is HttpRequestException or OperationCanceledException or JsonException or InvalidOperationException)
    {
        return Results.StatusCode(503);
    }
    catch (Exception e) when (e is FormatException or KeyNotFoundException or CryptographicException)
    {
        return Results.BadRequest();
    }
});

app.MapPost("/confirm/{channel}/{instance:guid}", async (string channel, Guid instance,
    PaymentRequest request, IDataProtectionProvider keys, CancellationToken ct) =>
{
    var (provider, error) = Resolve(channel, instance, request.ProtectedSettings, keys);
    if (error != null) return error;
    if (!provider!.Configured) return Results.StatusCode(503);
    try
    {
        return Results.Ok(await provider.ConfirmAsync(request.Query!, ct));
    }
    catch (Exception e) when (e is HttpRequestException or OperationCanceledException or JsonException or InvalidOperationException)
    {
        return Results.StatusCode(503);
    }
    catch (Exception e) when (e is FormatException or KeyNotFoundException or CryptographicException)
    {
        return Results.BadRequest();
    }
});

static (Provider? Provider, IResult? Error) Resolve(string channel, Guid instance, string? protectedSettings,
    IDataProtectionProvider keys)
{
    if (instance == Guid.Empty) return (null, Results.BadRequest());
    if (string.IsNullOrEmpty(protectedSettings)) return (null, Results.BadRequest());
    try
    {
        var json = keys.CreateProtector("ProviderSettings.v1", channel, instance.ToString("N")).Unprotect(protectedSettings);
        var settings = JsonSerializer.Deserialize<Dictionary<string, string?>>(json);
        var provider = settings is null ? null : Provider.FromSettings(channel, settings);
        if (provider is null) return (null, Results.NotFound());
        return (provider, null);
    }
    catch (Exception e) when (e is CryptographicException or JsonException or FormatException)
    {
        return (null, Results.BadRequest());
    }
}

app.Run();

static IDataProtector Protector(IDataProtectionProvider keys, string channel, Guid instance) =>
    keys.CreateProtector("ProviderSettings.v1", channel, instance.ToString("N"));

internal sealed record VerifyRequest(string ProtectedSettings, byte[] Body, string ContentType, Dictionary<string, string> Headers);
internal sealed record PaymentRequest(string ProtectedSettings, CreateRequest? Create, QueryRequest? Query);
