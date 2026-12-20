using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Diagnostics;

namespace AuthCenter.Handler
{
    public class GlobalExceptionHandler : IExceptionHandler
    {
        public async ValueTask<bool> TryHandleAsync(HttpContext httpContext, Exception exception, CancellationToken cancellationToken)
        {
            httpContext.Response.StatusCode = StatusCodes.Status500InternalServerError;
            var resp = JSONResult.ResponseError("服务器处理请求时发生错误");

            httpContext.Response.ContentType = "application/json";

            await httpContext.Response.WriteAsJsonAsync(resp, cancellationToken);

            return true;
        }
    }
}
