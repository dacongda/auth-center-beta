using AuthCenter.HostServices;
using AuthCenter.Models;
using Microsoft.AspNetCore.Mvc.Controllers;

namespace AuthCenter.Services;

// Request-local metadata only. Authentication flows can resolve a different account than the
// incoming session (or no session at all); never treat a submitted alias as an authenticated ID.
public sealed class OperationAudit(string operation)
{
    public string Operation { get; set; } = operation;
    public string? UserId { get; private set; }
    public int? OrganizationId { get; private set; }
    public string? TargetId { get; set; }
    public string Outcome { get; set; } = "success";

    public void Identify(User user, int? organizationId = null)
    {
        UserId = user.Id;
        OrganizationId = organizationId ?? GroupHierarchy.RootId(user);
    }
}

public sealed class OperationAuditMiddleware(RequestDelegate next, OperationLogQueue queue)
{
    public async Task InvokeAsync(HttpContext context)
    {
        var action = context.GetEndpoint()?.Metadata.GetMetadata<ControllerActionDescriptor>();
        var method = context.Request.Method;
        if (action is null || !ShouldAudit(action, method))
        {
            await next(context);
            return;
        }

        var audit = new OperationAudit($"{action.ControllerName}.{action.ActionName}");
        if (audit.Operation is not ("Auth.Login" or "Auth.Register" or "Auth.ChangeInitialPassword"
            or "Auth.ResetPassword" or "Fido2.CreateAssertion") && context.Items["user"] is User user)
            audit.Identify(user);
        context.Features.Set(audit);

        var status = StatusCodes.Status500InternalServerError;
        try
        {
            await next(context);
            status = context.Response.StatusCode;
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            status = StatusCodes.Status499ClientClosedRequest;
            throw;
        }
        finally
        {
            // Snapshot only primitive, allow-listed fields. Neither HttpContext nor a scoped service
            // may escape the request. Paths, query strings, headers and bodies can all contain secrets.
            queue.Enqueue(new OperationLog
            {
                UserId = audit.UserId, OrganizationId = audit.OrganizationId, Operation = audit.Operation,
                TargetId = audit.TargetId is { Length: > 0 and <= 256 } id && !id.Any(char.IsControl) ? id : null,
                Method = method, IpAddress = context.Connection.RemoteIpAddress?.ToString(),
                Outcome = status is >= 200 and < 400 ? audit.Outcome : "failure",
                StatusCode = status, TraceId = context.TraceIdentifier
            });
        }
    }

    private static bool ShouldAudit(ControllerActionDescriptor action, string method)
    {
        // External protocol exchanges, public checkout and callbacks are not console user actions.
        if (action.ControllerName is "OAuth" or "Cas" or "Saml" or "PaymentApp" or "PaymentStore"
            || (action.ControllerName == "Payment" && action.ActionName == "Notify")) return false;
        return HttpMethods.IsPost(method) || HttpMethods.IsPut(method) || HttpMethods.IsPatch(method)
            || HttpMethods.IsDelete(method) || (action.ControllerName == "Group" && action.ActionName == "RefreshChain");
    }
}
