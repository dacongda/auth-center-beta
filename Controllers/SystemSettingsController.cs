using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using System.Data;

namespace AuthCenter.Controllers;

[ApiController]
[Authorize(Policy = ManagementScope.PlatformPolicy)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[Route("api/system/settings")]
public sealed class SystemSettingsController(AuthCenterDbContext db) : ControllerBase
{
    public sealed record LoginOrganizationChange(int? GroupId, bool UserChoice = false);
    public sealed record LoginOrganizationOption(int Id, string Name, string DisplayName, bool IsBuiltIn, bool HasDefaultApplication, bool Eligible);
    public sealed record LoginOrganizationView(int? ConfiguredGroupId, int? EffectiveGroupId, string? EffectiveGroupName,
        string? EffectiveGroupDisplayName, bool FallbackToBuiltIn, bool UserChoice, bool BuiltInHasDefaultApplication,
        LoginOrganizationOption[] Options);

    private bool IsPlatform => ManagementScope.Current(HttpContext).IsPlatform;

    private async Task<LoginOrganizationView> DescribeAsync(CancellationToken ct)
    {
        var resolution = await DefaultLoginOrganization.ResolveAsync(db, ct);
        var eligible = (await DefaultLoginOrganization.EligibleRootsAsync(db, ct)).Select(g => g.Id).ToHashSet();
        var roots = await db.PhysicalGroups.AsNoTracking().Where(g => g.ParentId == 0).OrderBy(g => g.Id)
            .Select(g => new { g.Id, g.Name, g.DisplayName, HasDefaultApplication = g.DefaultApplicationId != null })
            .ToListAsync(ct);
        var options = roots.Select(g => new LoginOrganizationOption(g.Id, g.Name, g.DisplayName,
            g.Name == ManagementScope.BuiltInName, g.HasDefaultApplication, eligible.Contains(g.Id))).ToArray();
        return new(resolution.ConfiguredGroupId, resolution.Effective?.Id, resolution.Effective?.Name,
            resolution.Effective?.DisplayName, resolution.FallbackToBuiltIn,
            resolution.UserChoice,
            options.Any(o => o.IsBuiltIn && o.HasDefaultApplication), options);
    }

    [HttpGet("login-organization")]
    public async Task<IActionResult> GetLoginOrganization(CancellationToken ct)
    {
        if (!IsPlatform) return Forbid();
        return Ok(JSONResult.ResponseOk(await DescribeAsync(ct)));
    }

    [HttpPut("login-organization")]
    [RequestSizeLimit(1024)]
    public async Task<IActionResult> UpdateLoginOrganization(LoginOrganizationChange change, CancellationToken ct)
    {
        if (!IsPlatform) return Forbid();
        await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);
        int? configured = null;
        var userChoice = change.UserChoice;
        if (!userChoice && change.GroupId is int groupId)
        {
            if (groupId <= 0) return BadRequest(JSONResult.ResponseError("默认登录组织无效"));
            var group = await db.PhysicalGroups.AsNoTracking().FirstOrDefaultAsync(g => g.Id == groupId && g.ParentId == 0, ct);
            if (group is null) return BadRequest(JSONResult.ResponseError("请选择已存在的顶级组织"));
            if (group.Name != ManagementScope.BuiltInName)
            {
                if (!await DefaultLoginOrganization.IsEligibleAsync(db, group.Id, ct))
                    return BadRequest(JSONResult.ResponseError("该组织未配置可用的默认应用"));
                configured = group.Id;
            }
        }
        var actor = HttpContext.Items["user"] as User;
        var setting = await db.SystemSettings.SingleOrDefaultAsync(s => s.Id == SystemSetting.SingletonId, ct);
        var now = DateTime.UtcNow;
        if (setting is null)
        {
            setting = new SystemSetting
            {
                Id = SystemSetting.SingletonId, DefaultLoginGroupId = configured, AllowUserChoice = userChoice,
                UpdatedAt = now, UpdatedBy = actor?.Id
            };
            db.SystemSettings.Add(setting);
        }
        else
        {
            setting.DefaultLoginGroupId = configured;
            setting.AllowUserChoice = userChoice;
            setting.UpdatedAt = now;
            setting.UpdatedBy = actor?.Id;
        }
        try
        {
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException
            { SqlState: PostgresErrorCodes.UniqueViolation or PostgresErrorCodes.SerializationFailure })
        {
            return Conflict(JSONResult.ResponseError("设置已被其他管理员修改，请刷新后重试"));
        }
        catch (PostgresException ex) when (ex.SqlState is PostgresErrorCodes.SerializationFailure or PostgresErrorCodes.UniqueViolation)
        {
            return Conflict(JSONResult.ResponseError("设置已被其他管理员修改，请刷新后重试"));
        }
        return Ok(JSONResult.ResponseOk(await DescribeAsync(ct)));
    }
}
