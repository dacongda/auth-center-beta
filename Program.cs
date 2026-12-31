using AuthCenter.Data;
using AuthCenter.Handler;
using AuthCenter.HostServices;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.FileProviders;
using System.Diagnostics;
using System.Linq;
using System.Threading.RateLimiting;
var builder = WebApplication.CreateBuilder(args);

var dataProtection = builder.Services.AddDataProtection().SetApplicationName("AuthCenter");
if (builder.Configuration["DataProtection:KeyDirectory"] is { Length: > 0 } keyDirectory)
    dataProtection.PersistKeysToFileSystem(new DirectoryInfo(keyDirectory));

builder.Services.AddDbContext<AuthCenterDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("UserContext") ?? throw new InvalidOperationException("Connection string 'UserContext' not found."))
    .UseSnakeCaseNamingConvention());

builder.Services.AddAuthCenterRedis(builder.Configuration.GetConnectionString("RedisContext")
    ?? throw new InvalidOperationException("Connection string 'RedisContext' not found."));

// Add services to the container.
builder.Services.AddAuthentication(config =>
 {
     config.DefaultAuthenticateScheme = UserRoleAuthorizationHandler.UserRoleSchemeName;
     config.DefaultChallengeScheme = UserRoleAuthorizationHandler.UserRoleSchemeName;
     config.AddScheme<UserRoleAuthorizationHandler>(UserRoleAuthorizationHandler.UserRoleSchemeName, UserRoleAuthorizationHandler.UserRoleSchemeName);
     config.AddScheme<BasicAuthorizationHandler>(BasicAuthorizationHandler.BasicSchemeName, BasicAuthorizationHandler.BasicSchemeName);
     config.AddScheme<BearerAuthorizationHandler>(BearerAuthorizationHandler.BearerSchemeName, BearerAuthorizationHandler.BearerSchemeName);
     config.AddScheme<PaymentAppAuthenticationHandler>(PaymentAppAuthenticationHandler.SchemeName, PaymentAppAuthenticationHandler.SchemeName);
 });
builder.Services.AddAuthorization(options =>
    options.AddPolicy(ManagementScope.PlatformPolicy, policy => policy
        .AddAuthenticationSchemes(UserRoleAuthorizationHandler.UserRoleSchemeName)
        .RequireAuthenticatedUser().RequireRole(ManagementScope.PlatformRole)));
builder.Services.AddCors();
builder.Services.AddScoped<ICorsPolicyProvider, OidcCorsPolicyProvider>();
builder.Services.AddControllers(options => options.Filters.Add<OperationAuditFilter>()).ConfigureApiBehaviorOptions(options =>
{
    options.InvalidModelStateResponseFactory = context =>
    {
        var error = new ValidationProblemDetails(context.ModelState);
        var path = context.HttpContext.Request.Path;
        var result = new JsonResult(JSONResult.ResponseError(error.Title?.ToString() ?? ""));
        if (path.StartsWithSegments("/api/payment") || path.StartsWithSegments("/api/pay")
            || path.StartsWithSegments("/api/modules/payment"))
            result.StatusCode = StatusCodes.Status400BadRequest;
        return result;
    };
}).AddXmlDataContractSerializerFormatters().AddJsonOptions(options =>
{
    options.JsonSerializerOptions.DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull;
});

var sessionName = $"{builder.Configuration.GetSection("ServerStrings")["ServerName"]?.Replace(" ", "")}.Session";

builder.Services.AddSession(options =>
{
    options.Cookie.HttpOnly = true;
    options.Cookie.Name = sessionName;
    options.IdleTimeout = TimeSpan.FromDays(30);
    options.Cookie.MaxAge = TimeSpan.FromDays(30);
    options.Cookie.IsEssential = true;
});

// Learn more about configuring Swagger/OpenAPI at https://aka.ms/aspnetcore/swashbuckle
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options => options.CustomSchemaIds(x => x.FullName));
builder.Services.AddSingleton<IHttpContextAccessor, HttpContextAccessor>();


builder.Services.AddSingleton<IVerificationCodeService, VerificationCodeService>();
builder.Services.AddScoped<VerificationDeliveryService>();
builder.Services.AddHttpClient(PaymentModule.Key, client =>
{
    client.Timeout = TimeSpan.FromSeconds(2);
    client.MaxResponseContentBufferSize = 64 * 1024;
}).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
{
    AllowAutoRedirect = false, UseCookies = false, UseProxy = false
});
builder.Services.AddScoped<PaymentModule>();
builder.Services.AddScoped<PaymentSessions>();
builder.Services.AddScoped<PaymentOrderService>();
builder.Services.AddSingleton<PaymentWebhookQueue>();
builder.Services.AddHostedService<PaymentWebhookDispatcher>();
builder.Services.AddHostedService<PaymentOrderPollingService>();
builder.Services.AddSingleton<OperationLogQueue>();
builder.Services.AddHostedService<OperationLogWriter>();
builder.Services.AddExceptionHandler<GlobalExceptionHandler>();

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    foreach (var proxy in builder.Configuration.GetSection("ReverseProxy:KnownProxies").Get<string[]>() ?? [])
        if (System.Net.IPAddress.TryParse(proxy, out var address)) options.KnownProxies.Add(address);
});

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
    static RateLimitPartition<string> BySource(HttpContext httpContext)
    {
        // A caller can discard its session cookie; partition on the trusted, processed source address instead.
        var source = httpContext.Connection.RemoteIpAddress?.MapToIPv6().ToString() ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter(source,
            _ => new FixedWindowRateLimiterOptions
            {
                AutoReplenishment = true,
                PermitLimit = 5,
                Window = TimeSpan.FromMinutes(1)
            });
    }
    options.AddPolicy("login", BySource);
    options.AddPolicy("passwordChange", BySource);
    static RateLimitPartition<string> ByPaymentSource(HttpContext httpContext) =>
        RateLimitPartition.GetFixedWindowLimiter(
            httpContext.Connection.RemoteIpAddress?.MapToIPv6().ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions { AutoReplenishment = true, PermitLimit = 120, Window = TimeSpan.FromMinutes(1) });
    options.AddPolicy("payment-public", ByPaymentSource);
    options.AddPolicy("payment-app", ByPaymentSource);
    options.AddConcurrencyLimiter("payment-notify", options => options.PermitLimit = 16);

    options.AddPolicy("userVerify", httpContext =>
    {
        var userId = httpContext.User.Identity?.Name;

        if (userId != null)
        {
            return RateLimitPartition.GetFixedWindowLimiter(userId,
            partition => new FixedWindowRateLimiterOptions
            {
                AutoReplenishment = true,
                PermitLimit = 5,
                Window = TimeSpan.FromMinutes(5)
            });
        }

        return RateLimitPartition.GetNoLimiter("");
    });
});

builder.Services.AddHostedService<CleanExpiredTokenService>();

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AuthCenterDbContext>();
    db.Database.Migrate();
}

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

var currentDir = Directory.GetCurrentDirectory();
var baseDir = Path.Combine(currentDir, builder.Configuration["baseDir"] ?? "./upload");

if (!Directory.Exists(baseDir))
{
    Directory.CreateDirectory(baseDir);
}

app.UseForwardedHeaders();
app.UseExceptionHandler(o => { });

app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/pay")
        || context.Request.Path.StartsWithSegments("/api/pay")
        || context.Request.Path.StartsWithSegments("/api/payment/app"))
    {
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers.CacheControl = "no-store";
    }
    await next();
});

app.UseStaticFiles(new StaticFileOptions
{
    FileProvider = new PhysicalFileProvider(baseDir),
    RequestPath = "/api/static"
});

app.UseHttpsRedirection();
app.UseDefaultFiles();
app.UseStaticFiles();

app.UseRouting();
app.UseCors();
static bool PaymentStatelessPath(PathString path) =>
    path.StartsWithSegments("/api/modules/payment/notify")
    || path.StartsWithSegments("/api/payment/app")
    || path.StartsWithSegments("/api/pay")
    || path.StartsWithSegments("/pay");

app.UseWhen(context => !PaymentStatelessPath(context.Request.Path), browser =>
{
    browser.UseSession();
    browser.UseMiddleware<SessionInitializationMiddleware>();
    browser.UseAuthentication();
});
app.UseMiddleware<OperationAuditMiddleware>();
// 浏览器的 userVerify 按已登录用户限流；支付 Basic 凭证由后续授权策略验证。
app.UseRateLimiter();
app.UseAuthorization();

var performanceLogger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("PerformanceLog");
app.Use(async (context, next) =>
{
    var started = Stopwatch.GetTimestamp();
    try
    {
        await next();
    }
    finally
    {
        performanceLogger.LogInformation("TraceId:{TraceId}, RequestMethod:{RequestMethod}, RequestPath:{RequestPath}, ElapsedMilliseconds:{ElapsedMilliseconds}, Response StatusCode: {StatusCode}",
            context.TraceIdentifier, context.Request.Method, context.GetEndpoint() is RouteEndpoint endpoint
                && PaymentStatelessPath(context.Request.Path) ? endpoint.RoutePattern.RawText : context.Request.Path.Value,
            Stopwatch.GetElapsedTime(started).TotalMilliseconds, context.Response.StatusCode);
    }
});

app.MapControllers();
app.MapFallback("/api/{**slug}", () => Results.NotFound());
app.MapFallbackToFile("index.html");

app.Run();
