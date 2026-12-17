using AuthCenter.Data;
using AuthCenter.Handler;
using AuthCenter.HostServices;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.FileProviders;
using System.Diagnostics;
using System.Linq;
using System.Threading.RateLimiting;
var builder = WebApplication.CreateBuilder(args);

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
 });
builder.Services.AddAuthorization(options =>
    options.AddPolicy(ManagementScope.PlatformPolicy, policy => policy
        .AddAuthenticationSchemes(UserRoleAuthorizationHandler.UserRoleSchemeName)
        .RequireAuthenticatedUser().RequireRole(ManagementScope.PlatformRole)));
builder.Services.AddCors();
builder.Services.AddScoped<ICorsPolicyProvider, OidcCorsPolicyProvider>();
builder.Services.AddControllers().ConfigureApiBehaviorOptions(options =>
{
    options.InvalidModelStateResponseFactory = context =>
    {
        var error = new ValidationProblemDetails(context.ModelState);

        return new JsonResult(JSONResult.ResponseError(error.Title?.ToString() ?? ""));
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

app.UseStaticFiles(new StaticFileOptions
{
    FileProvider = new PhysicalFileProvider(baseDir),
    RequestPath = "/api/static"
});

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseDefaultFiles();

app.UseRouting();
app.UseCors();
app.UseSession();
app.UseMiddleware<SessionInitializationMiddleware>();
app.UseAuthentication();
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
            context.TraceIdentifier, context.Request.Method, context.Request.Path,
            Stopwatch.GetElapsedTime(started).TotalMilliseconds, context.Response.StatusCode);
    }
});

app.UseRateLimiter();

app.MapControllers();
app.MapFallbackToFile("index.html");
app.UseExceptionHandler(o => { });

app.Run();
