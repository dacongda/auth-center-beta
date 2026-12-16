using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Data;

namespace AuthCenter.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize(Roles = "admin")]
public class VirtualGroupController(AuthCenterDbContext db) : ControllerBase
{
    public record Input(int Id, string Name, int RootGroupId, string[] MemberIds, bool? AllowBulkSshKeys = null);

    private ManagementScope Scope => ManagementScope.Current(HttpContext);
    private IQueryable<VirtualGroup> Groups => Scope.VirtualGroups(db);

    private async Task<bool> CanManageRoot(int id) => Scope.IsAdmin
        && await Scope.Groups(db).AnyAsync(g => g.Id == id && g.ParentId == 0);

    [HttpGet("list")]
    public async Task<JSONResult> List(int page = 1, int pageSize = 20, int? rootGroupId = null, bool all = false)
    {
        var groups = Groups;
        if (rootGroupId.HasValue) groups = groups.Where(g => g.RootGroupId == rootGroupId);
        // The merged tree is paged locally. It needs paths, not the membership of each group.
        var rows = groups.OrderBy(g => g.RootGroupId).ThenBy(g => g.Name)
            .Select(g => new { g.Id, g.Name, g.RootGroupId, g.VirtualParentChain, g.AllowBulkSshKeys, RootGroupName = g.RootGroup.Name });
        var items = await (all ? rows : rows.Skip((page - 1) * pageSize).Take(pageSize)).ToListAsync();
        return JSONResult.ResponseList(items, all ? items.Count : await groups.CountAsync());
    }

    [HttpGet]
    public async Task<JSONResult> Get(int id)
    {
        var group = await Groups.Where(g => g.Id == id)
            .Select(g => new { g.Id, g.Name, g.RootGroupId, g.VirtualParentChain, g.AllowBulkSshKeys }).SingleOrDefaultAsync();
        if (group is null) return JSONResult.ResponseError("虚拟群组不存在或无权访问");
        var members = await GroupHierarchy.OrganizationUsers(db, group.RootGroupId)
            .Where(u => u.VirtualGroupIds.Contains(id))
            .OrderBy(u => u.Id).Select(u => new { u.Id, u.Name, GroupName = u.Group!.Name }).ToListAsync();
        return JSONResult.ResponseOk(new { group.Id, group.Name, group.RootGroupId, group.VirtualParentChain, group.AllowBulkSshKeys, members });
    }

    [HttpGet("candidates")]
    public async Task<JSONResult> Candidates(int rootGroupId, string? search = null)
    {
        if (!await CanManageRoot(rootGroupId)) return JSONResult.ResponseError("请选择有管理权限的顶级群组");
        var users = GroupHierarchy.OrganizationUsers(db, rootGroupId);
        if (!string.IsNullOrWhiteSpace(search))
            users = users.Where(u => u.Id.Contains(search) || u.Name.Contains(search));
        return JSONResult.ResponseOk(await users.OrderBy(u => u.Id).Take(100)
            .Select(u => new { u.Id, u.Name, GroupName = u.Group!.Name }).ToListAsync());
    }

    [HttpPost]
    public Task<JSONResult> Add(Input input) => Save(input, true);

    [HttpPut]
    public Task<JSONResult> Update(Input input) => Save(input, false);

    private async Task<JSONResult> Save(Input input, bool create)
    {
        var name = input.Name?.Trim();
        if (string.IsNullOrEmpty(name) || name.Length > 100) return JSONResult.ResponseError("虚拟群组名称须为 1 至 100 个字符");
        if (!GroupHierarchy.ValidSegment(name)) return JSONResult.ResponseError("虚拟群组名不能包含路径分隔符");
        if ((create ? input.Id != 0 : input.Id <= 0) || input.MemberIds is null)
            return JSONResult.ResponseError("虚拟群组参数无效");

        await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var root = await Scope.Groups(db).SingleOrDefaultAsync(g => g.Id == input.RootGroupId && g.ParentId == 0);
        if (!Scope.IsAdmin || root is null) return JSONResult.ResponseError("请选择有管理权限的顶级群组");
        var target = create ? new VirtualGroup { Name = name, RootGroupId = root.Id, DisableSignup = true, CreatedAt = DateTime.UtcNow }
            : await Groups.SingleOrDefaultAsync(g => g.Id == input.Id);
        if (target is null || target.RootGroupId != input.RootGroupId)
            return JSONResult.ResponseError("虚拟群组不存在或所属组织不匹配");

        var ids = input.MemberIds.Distinct(StringComparer.Ordinal).ToArray();
        if (await GroupHierarchy.OrganizationUsers(db, input.RootGroupId).CountAsync(u => ids.Contains(u.Id)) != ids.Length)
            return JSONResult.ResponseError("成员必须属于同一顶级群组");
        target.Name = name;
        target.DisplayName = name;
        if (input.AllowBulkSshKeys is bool allowBulk) target.AllowBulkSshKeys = allowBulk;
        target.UpdatedAt = DateTime.UtcNow;
        GroupHierarchy.SetVirtualChain(target, root);
        if (create) db.VirtualGroups.Add(target);
        try
        {
            await db.SaveChangesAsync();
            // Only touch changed memberships. Removing an element preserves the existing order.
            await db.Database.ExecuteSqlAsync($"""
                UPDATE "user" SET virtual_group_ids = ARRAY(
                    SELECT unnest(array_append(virtual_group_ids, {target.Id})) ORDER BY 1)
                WHERE id = ANY({ids}) AND NOT (virtual_group_ids @> ARRAY[{target.Id}]);
                UPDATE "user" SET virtual_group_ids = array_remove(virtual_group_ids, {target.Id})
                WHERE virtual_group_ids @> ARRAY[{target.Id}] AND NOT (id = ANY({ids}));
                """);
            await transaction.CommitAsync();
            return JSONResult.ResponseOk(new { target.Id });
        }
        catch (DbUpdateException)
        {
            return JSONResult.ResponseError("保存失败，请检查组织内是否有同名虚拟群组或成员已变更");
        }
    }

    [HttpDelete]
    public async Task<JSONResult> Delete(int id)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
        var deleted = await Groups.Where(g => g.Id == id && !db.Application.Any(a => a.VirtualGroupIds.Contains(g.Id)))
            .ExecuteDeleteAsync();
        if (deleted == 1)
            await db.Database.ExecuteSqlAsync($"""
                UPDATE "user" SET virtual_group_ids = array_remove(virtual_group_ids, {id})
                WHERE virtual_group_ids @> ARRAY[{id}]
                """);
        await transaction.CommitAsync();
        return deleted == 1 ? JSONResult.ResponseOk() : JSONResult.ResponseError("虚拟群组不存在、无权删除或仍有关联应用");
    }
}
