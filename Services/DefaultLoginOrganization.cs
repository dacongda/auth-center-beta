using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Services;

/// <summary>
/// 裸访问登录页（/、/auth/login）时的默认顶级组织解析。
/// 没有配置、配置的组织已删除/移动/清空默认应用，或默认应用不再授权该组织时，均回退 built-in。
/// </summary>
public static class DefaultLoginOrganization
{
    /// <summary>所有可作为默认登录组织的顶级组织（物理顶级、有默认应用且该应用仍授权本组织），按 ID 排序。</summary>
    public static async Task<List<Group>> EligibleRootsAsync(AuthCenterDbContext db, CancellationToken cancellationToken = default)
    {
        var roots = await db.PhysicalGroups.AsNoTracking()
            .Where(g => g.ParentId == 0 && g.DefaultApplicationId != null)
            .OrderBy(g => g.Id).ToListAsync(cancellationToken);
        if (roots.Count == 0) return [];
        var appIds = roots.Select(g => g.DefaultApplicationId!.Value).Distinct().ToArray();
        var applications = await db.Application.AsNoTracking()
            .Where(a => appIds.Contains(a.Id)).ToListAsync(cancellationToken);
        var appById = applications.ToDictionary(a => a.Id);

        var needsVirtual = roots.Any(g => appById.TryGetValue(g.DefaultApplicationId!.Value, out var app)
            && app.VirtualGroupIds.Length > 0 && !app.GroupIds.Contains(g.Id));
        List<VirtualGroup> virtualGroups = [];
        if (needsVirtual)
        {
            var rootIds = roots.Select(g => g.Id).ToArray();
            virtualGroups = await db.VirtualGroups.AsNoTracking()
                .Where(v => rootIds.Contains(v.RootGroupId)).ToListAsync(cancellationToken);
        }

        return roots.Where(g =>
        {
            if (!appById.TryGetValue(g.DefaultApplicationId!.Value, out var app)) return false;
            if (app.GroupIds.Contains(g.Id)) return true;
            return app.VirtualGroupIds.Length > 0
                && virtualGroups.Any(v => v.RootGroupId == g.Id && app.VirtualGroupIds.Contains(v.Id));
        }).ToList();
    }

    /// <summary>保存配置前校验目标组织可用于默认登录页。所有字段来自服务端查询结果。</summary>
    public static async Task<bool> IsEligibleAsync(AuthCenterDbContext db, int groupId, CancellationToken cancellationToken = default) =>
        (await EligibleRootsAsync(db, cancellationToken)).Any(g => g.Id == groupId);

    public sealed record Resolution(Group? Effective, int? ConfiguredGroupId, bool FallbackToBuiltIn, bool UserChoice);

    public static async Task<Resolution> ResolveAsync(AuthCenterDbContext db, CancellationToken cancellationToken = default)
    {
        var setting = await db.SystemSettings.AsNoTracking()
            .Select(s => new { s.DefaultLoginGroupId, s.AllowUserChoice }).FirstOrDefaultAsync(cancellationToken);
        if (setting?.AllowUserChoice == true) return new(null, null, false, true);
        var configured = setting?.DefaultLoginGroupId;
        if (configured is int id)
        {
            var eligible = await EligibleRootsAsync(db, cancellationToken);
            if (eligible.FirstOrDefault(g => g.Id == id) is { } configuredGroup)
                return new(configuredGroup, id, false, false);
        }
        var builtIn = await db.PhysicalGroups.AsNoTracking()
            .FirstOrDefaultAsync(g => g.Name == ManagementScope.BuiltInName && g.ParentId == 0, cancellationToken);
        return new(builtIn, configured, configured is not null && configured != builtIn?.Id, false);
    }

    public static void ClearIfMatches(AuthCenterDbContext db, int groupId)
    {
        var settings = db.SystemSettings.Where(s => s.DefaultLoginGroupId == groupId).ToList();
        var now = DateTime.UtcNow;
        foreach (var setting in settings)
        {
            setting.DefaultLoginGroupId = null;
            setting.UpdatedAt = now;
        }
    }
}
