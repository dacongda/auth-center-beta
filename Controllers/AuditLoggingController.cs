using AuthCenter.Data;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Security.Cryptography;
using System.Text;

namespace AuthCenter.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuditLoggingController(AuthCenterDbContext authCenterDbContext) : Controller
    {
        private readonly AuthCenterDbContext _authCenterDbContext = authCenterDbContext;

        [HttpGet("getOperationLogList", Name = "GetOperationLogList")]
        [Authorize(Roles = "admin")]
        public async Task<JSONResult> GetOperationLogList(int page, int pageSize, string? userId = null)
        {
            if (page < 1 || pageSize is < 1 or > 200 || (long)(page - 1) * pageSize > int.MaxValue)
                return JSONResult.ResponseError("分页参数无效");
            var scope = ManagementScope.Current(HttpContext);
            if (!scope.IsAdmin) return JSONResult.ResponseError("无权查看审计日志");

            var logs = _authCenterDbContext.OperationLogs.AsNoTracking();
            if (!scope.IsPlatform)
            {
                // A transfer or a reused account ID must not expose the previous organization’s history.
                var memberIds = scope.Users(_authCenterDbContext).Select(u => u.Id);
                logs = logs.Where(l => l.OrganizationId == scope.ManagementGroupId && l.UserId != null && memberIds.Contains(l.UserId));
            }
            if (!string.IsNullOrWhiteSpace(userId)) logs = logs.Where(l => l.UserId == userId);
            var count = await logs.CountAsync(HttpContext.RequestAborted);
            var rows = await logs.OrderByDescending(l => l.OccurredAt).ThenByDescending(l => l.Id)
                .Skip((page - 1) * pageSize).Take(pageSize)
                .Select(l => new { l.Id, l.OccurredAt, l.UserId, l.Operation, l.TargetId, l.Method,
                    l.IpAddress, l.Outcome, l.StatusCode, l.TraceId }).ToListAsync(HttpContext.RequestAborted);
            return JSONResult.ResponseList(rows, count);
        }

        [HttpGet("getUserSessionList", Name = "GetUserSessionList")]
        [Authorize(Roles = "admin")]
        public async Task<JSONResult> GetUserSessionList(int page, int pageSize)
        {
            if (page < 1 || pageSize is < 1 or > 200 || (long)(page - 1) * pageSize > int.MaxValue)
                return JSONResult.ResponseError("分页参数无效");
            var scope = ManagementScope.Current(HttpContext);
            if (!scope.IsAdmin) return JSONResult.ResponseError("无权查看审计日志");

            var sessions = _authCenterDbContext.UserSessions.AsNoTracking().Where(us => us.LoginType == "login");
            if (!scope.IsPlatform)
            {
                // Shared applications can have users from multiple organizations. Scope by the account, not the app.
                var memberIds = scope.Users(_authCenterDbContext).Select(u => u.Id);
                sessions = sessions.Where(s => memberIds.Contains(s.UserId));
            }
            var count = await sessions.CountAsync();
            var pageQuery = sessions.OrderByDescending(s => s.ExpiredAt).ThenBy(s => s.SessionId)
                .Skip((page - 1) * pageSize).Take(pageSize);
            if (scope.IsPlatform) return JSONResult.ResponseList(await pageQuery.ToListAsync(), count);

            // Both SessionId and LoginToken can contain the live login credential. Only expose a one-way row key.
            var rows = await pageQuery.Select(s => new
            {
                id = AuditRowId(s.SessionId), s.UserId, s.LoginType, s.LoginMethod,
                s.LoginApplication, s.LoginIp, s.LoginVia, s.ExpiredAt
            }).ToListAsync();
            return JSONResult.ResponseList(rows, count);
        }

        private static string AuditRowId(string sessionId) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sessionId)));

        [HttpGet("getMySessionList", Name = "GetMySessionList")]
        [Authorize(Roles = "admin,user")]
        public async Task<JSONResult> GetMySessionList(int page = 1, int pageSize = 0)
        {
            var sessions = _authCenterDbContext.UserSessions.AsNoTracking()
                .Where(us => us.LoginType == "login" && us.UserId == User.Identity!.Name)
                .OrderByDescending(s => s.ExpiredAt).ThenBy(s => s.SessionId).AsQueryable();
            // The session management view requests all sessions; the dashboard only needs a preview.
            if (pageSize < 0) return JSONResult.ResponseError("分页参数无效");
            if (pageSize > 0)
            {
                if (page < 1 || (long)(page - 1) * pageSize > int.MaxValue)
                    return JSONResult.ResponseError("分页参数无效");
                sessions = sessions.Skip((page - 1) * pageSize).Take(pageSize);
            }
            return JSONResult.ResponseOk(await sessions.ToListAsync());
        }
    }
}
