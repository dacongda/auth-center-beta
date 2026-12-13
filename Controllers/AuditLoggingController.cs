using AuthCenter.Data;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuditLoggingController(AuthCenterDbContext authCenterDbContext) : Controller
    {
        private readonly AuthCenterDbContext _authCenterDbContext = authCenterDbContext;

        [HttpGet("getUserSessionList", Name = "GetUserSessionList")]
        [Authorize(Roles = "admin")]
        public async Task<JSONResult> GetUserSessionList(int page, int pageSize)
        {
            if (page < 1 || pageSize is < 1 or > 200 || (long)(page - 1) * pageSize > int.MaxValue)
                return JSONResult.ResponseError("分页参数无效");
            var sessions = _authCenterDbContext.UserSessions.AsNoTracking().Where(us => us.LoginType == "login");
            var count = await sessions.CountAsync();
            var sessionList = await sessions.OrderByDescending(s => s.ExpiredAt).ThenBy(s => s.SessionId)
                .Skip((page - 1) * pageSize).Take(pageSize).ToListAsync();
            return JSONResult.ResponseList(sessionList, count);
        }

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
