using AuthCenter.Controllers;
using AuthCenter.Models;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace AuthCenter.Services;

// Enrich middleware metadata from MVC values without buffering or re-reading either HTTP stream.
public sealed class OperationAuditFilter : IAsyncActionFilter, IAsyncAlwaysRunResultFilter
{
    public Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        if (context.HttpContext.Features.Get<OperationAudit>() is { } audit)
        {
            foreach (var (name, value) in context.ActionArguments)
            {
                switch (value)
                {
                    case int id when name == "id":
                        audit.TargetId = id.ToString();
                        break;
                    case string id when name == "id" && audit.Operation == "User.Delete":
                        audit.TargetId = id;
                        break;
                    case CreateUserRequest create:
                        audit.TargetId = create.Id;
                        break;
                    case UpdateUserRequest update:
                        audit.TargetId = update.Id;
                        if (!string.IsNullOrEmpty(update.NewPassword)) audit.Operation = "User.ResetPassword";
                        break;
                    case ModifySafeInfoRequest { Type: "Password" or "Email" or "Phone" } info:
                        audit.Operation = "User.Update" + info.Type;
                        break;
                    case UnbindThirdPartyRequest unbind:
                        audit.TargetId = unbind.UserId;
                        break;
                    case BaseModel { Id: > 0 } model when HttpMethods.IsPut(context.HttpContext.Request.Method):
                        audit.TargetId = model.Id.ToString();
                        break;
                    case VirtualGroupController.Input { Id: > 0 } group when audit.Operation == "VirtualGroup.Update":
                        audit.TargetId = group.Id.ToString();
                        break;
                    case LoginUser { Type: "bind" } when audit.Operation == "Auth.Login":
                        audit.Operation = "Auth.Bind";
                        break;
                }
            }
        }
        return next();
    }

    public Task OnResultExecutionAsync(ResultExecutingContext context, ResultExecutionDelegate next)
    {
        // Includes automatic model validation failures and Json(...) logout responses with HTTP 200.
        if (context.HttpContext.Features.Get<OperationAudit>() is { } audit
            && context.Result is ObjectResult { Value: JSONResult { code: not 0 } }
                or JsonResult { Value: JSONResult { code: not 0 } })
            audit.Outcome = "failure";
        return next();
    }
}
