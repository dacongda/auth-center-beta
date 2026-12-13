namespace AuthCenter.Services;

/// <summary>A browser cookie may outlive its cached session. Initialize server state, not just the cookie.</summary>
public sealed class SessionInitializationMiddleware(RequestDelegate next)
{
    private const string Marker = "AuthCenter:Initialized";

    public async Task InvokeAsync(HttpContext context)
    {
        await context.Session.LoadAsync(context.RequestAborted);
        if (!context.Session.TryGetValue(Marker, out _))
            context.Session.SetString(Marker, "1");
        await next(context);
    }
}
