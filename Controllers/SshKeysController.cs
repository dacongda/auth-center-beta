using AuthCenter.Data;
using AuthCenter.Handler;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace AuthCenter.Controllers;

[ApiController]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class SshKeysController(AuthCenterDbContext db) : ControllerBase
{
    public sealed record ImportKey(string PublicKey, string? Name = null);
    public sealed record RenameKey(string Name);
    public sealed record PersonalKey(int Id, string Name, string PublicKey, string Fingerprint, DateTime CreatedAt);

    private static bool ValidName(string name) => name.Length <= 100 && !name.Any(char.IsControl);

    [HttpGet("api/account/ssh-keys")]
    [Authorize(Roles = "admin,user")]
    public async Task<JSONResult> ListMine(CancellationToken ct)
    {
        var keys = await db.UserSshKeys.AsNoTracking().Where(k => k.UserId == User.Identity!.Name)
            .OrderBy(k => k.Id).Select(k => new PersonalKey(k.Id, k.Name, k.PublicKey, k.Fingerprint, k.CreatedAt)).ToListAsync(ct);
        return JSONResult.ResponseOk(keys);
    }

    [HttpPost("api/account/ssh-keys")]
    [Authorize(Roles = "admin,user")]
    public async Task<JSONResult> Import(ImportKey request, CancellationToken ct)
    {
        if (!SshPublicKeyParser.TryParse(request.PublicKey, out var publicKey, out var fingerprint))
            return JSONResult.ResponseError("请输入一条有效的 OpenSSH 公钥（Ed25519、RSA 或 ECDSA），不能使用私钥");

        var name = request.Name?.Trim() ?? "";
        if (!ValidName(name)) return JSONResult.ResponseError("名称不能超过 100 个字符或包含控制字符");
        var key = new UserSshKey { UserId = User.Identity!.Name!, Name = name, PublicKey = publicKey, Fingerprint = fingerprint, CreatedAt = DateTime.UtcNow };
        db.UserSshKeys.Add(key);
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException
            { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: "ix_user_ssh_keys_user_id_fingerprint" })
        {
            return JSONResult.ResponseError("该公钥已导入");
        }
        return JSONResult.ResponseOk(new PersonalKey(key.Id, key.Name, key.PublicKey, key.Fingerprint, key.CreatedAt));
    }

    [HttpPut("api/account/ssh-keys/{id:int}")]
    [Authorize(Roles = "admin,user")]
    public async Task<JSONResult> Rename(int id, RenameKey request, CancellationToken ct)
    {
        var name = request.Name?.Trim() ?? "";
        if (name.Length == 0 || !ValidName(name)) return JSONResult.ResponseError("请输入 1 到 100 个字符的名称，不能包含控制字符");
        var count = await db.UserSshKeys.Where(k => k.Id == id && k.UserId == User.Identity!.Name)
            .ExecuteUpdateAsync(set => set.SetProperty(k => k.Name, name), ct);
        return count == 1 ? JSONResult.ResponseOk() : JSONResult.ResponseError("公钥不存在");
    }

    [HttpDelete("api/account/ssh-keys/{id:int}")]
    [Authorize(Roles = "admin,user")]
    public async Task<JSONResult> Remove(int id, CancellationToken ct)
    {
        var count = await db.UserSshKeys.Where(k => k.Id == id && k.UserId == User.Identity!.Name).ExecuteDeleteAsync(ct);
        return count == 1 ? JSONResult.ResponseOk() : JSONResult.ResponseError("公钥不存在");
    }

    [HttpGet("api/groups/{groupId:int}/ssh-keys")]
    [Authorize(AuthenticationSchemes = BasicAuthorizationHandler.BasicSchemeName, Roles = "app")]
    public async Task<IActionResult> ReadGroup(int groupId, [FromQuery] string? userId = null,
        [FromQuery] int afterId = 0, [FromQuery] int limit = 100, CancellationToken ct = default)
    {
        if (HttpContext.Items["application"] is not Application app)
            return StatusCode(403, JSONResult.ResponseError("应用无权访问此群组"));

        IQueryable<User> members;
        bool allowBulk;
        if (app.VirtualGroupIds.Contains(groupId))
        {
            // Virtual grants are exact. A stale membership must not expose a different organization's keys.
            var group = await db.VirtualGroups
                .Where(g => g.Id == groupId && !g.RootGroup.IsVirtual && g.RootGroup.ParentId == 0)
                .Select(g => new { g.RootGroupId, g.AllowBulkSshKeys }).SingleOrDefaultAsync(ct);
            if (group is null) return NotFound(JSONResult.ResponseError("虚拟群组不存在"));
            allowBulk = group.AllowBulkSshKeys;
            members = GroupHierarchy.OrganizationUsers(db, group.RootGroupId)
                .Where(u => u.VirtualGroupIds.Contains(groupId));
        }
        else
        {
            if (app.GroupIds.Length == 0 || (!app.GroupIds.Contains(groupId) && !await GroupTree(app.GroupIds, false).ContainsAsync(groupId, ct)))
                return StatusCode(403, JSONResult.ResponseError("应用无权访问此群组"));
            var policy = await db.PhysicalGroups.Where(g => g.Id == groupId).Select(g => (bool?)g.AllowBulkSshKeys).SingleOrDefaultAsync(ct);
            if (policy is null) return NotFound(JSONResult.ResponseError("群组不存在"));
            allowBulk = policy.Value;
            var ids = GroupTree([groupId], userId is null);
            members = db.User.Where(u => u.GroupId.HasValue && ids.Contains(u.GroupId.Value));
        }

        if (Request.Query.ContainsKey("userId") && string.IsNullOrWhiteSpace(userId))
            return BadRequest(JSONResult.ResponseError("用户 ID 不能为空"));
        if (userId is null && !allowBulk) return StatusCode(403, JSONResult.ResponseError("此群组要求指定用户 ID"));
        if (limit is < 1 or > 200 || afterId < 0) return BadRequest(JSONResult.ResponseError("分页参数无效"));

        var keys = await (from k in db.UserSshKeys.AsNoTracking()
                          join u in members on k.UserId equals u.Id
                          where !u.IsForbidden && k.Id > afterId && (userId == null || u.Id == userId)
                          orderby k.Id
                          select new { k.Id, k.UserId, k.PublicKey, k.Fingerprint }).Take(limit + 1).ToListAsync(ct);
        int? nextAfterId = null;
        if (keys.Count > limit)
        {
            keys.RemoveAt(limit);
            nextAfterId = keys[^1].Id;
        }
        return Ok(JSONResult.ResponseOk(new { items = keys, nextAfterId }));
    }

    [HttpGet("api/groups/{groupId:int}/users")]
    [Authorize(AuthenticationSchemes = BasicAuthorizationHandler.BasicSchemeName, Roles = "app")]
    public async Task<IActionResult> ReadGroupUsers(int groupId, [FromQuery] int offset = 0,
        [FromQuery] int limit = 100, CancellationToken ct = default)
    {
        if (HttpContext.Items["application"] is not Application app)
            return StatusCode(403, JSONResult.ResponseError("应用无权访问此群组"));

        IQueryable<User> members;
        bool allowBulk;
        if (app.VirtualGroupIds.Contains(groupId))
        {
            // Virtual grants are exact; a stale membership must not expose another organization's users.
            var group = await db.VirtualGroups
                .Where(g => g.Id == groupId && !g.RootGroup.IsVirtual && g.RootGroup.ParentId == 0)
                .Select(g => new { g.RootGroupId, g.AllowBulkSshKeys }).SingleOrDefaultAsync(ct);
            if (group is null) return NotFound(JSONResult.ResponseError("虚拟群组不存在"));
            allowBulk = group.AllowBulkSshKeys;
            members = GroupHierarchy.OrganizationUsers(db, group.RootGroupId)
                .Where(u => u.VirtualGroupIds.Contains(groupId));
        }
        else
        {
            if (app.GroupIds.Length == 0 || (!app.GroupIds.Contains(groupId) && !await GroupTree(app.GroupIds, false).ContainsAsync(groupId, ct)))
                return StatusCode(403, JSONResult.ResponseError("应用无权访问此群组"));
            var policy = await db.PhysicalGroups.Where(g => g.Id == groupId).Select(g => (bool?)g.AllowBulkSshKeys).SingleOrDefaultAsync(ct);
            if (policy is null) return NotFound(JSONResult.ResponseError("群组不存在"));
            allowBulk = policy.Value;
            var ids = GroupTree([groupId], true);
            members = db.User.Where(u => u.GroupId.HasValue && ids.Contains(u.GroupId.Value));
        }

        // Reading member metadata in bulk is opt-in for the same group setting that controls
        // bulk SSH public key sharing. Disabled accounts are never returned.
        if (!allowBulk) return StatusCode(403, JSONResult.ResponseError("此群组未开启批量读取"));
        if (offset < 0 || limit is < 1 or > 200)
            return BadRequest(JSONResult.ResponseError("分页参数无效"));

        var users = await members.AsNoTracking()
            .Where(u => !u.IsForbidden)
            .OrderBy(u => u.Id)
            .Skip(offset).Take(limit + 1)
            .Select(u => new { id = u.Id, name = u.Name, email = u.Email })
            .ToListAsync(ct);
        int? nextOffset = null;
        if (users.Count > limit)
        {
            users.RemoveAt(limit);
            nextOffset = offset + limit;
        }
        return Ok(JSONResult.ResponseOk(new { items = users, nextOffset }));
    }

    // Follow actual parent IDs (not cached path strings). A bulk opt-out stops that branch.
    private IQueryable<int> GroupTree(int[] roots, bool bulkOnly) => db.Database.SqlQuery<int>($"""
        WITH RECURSIVE permitted(id) AS (
            SELECT id FROM "group" WHERE NOT is_virtual AND id = ANY({roots}) AND (NOT {bulkOnly} OR allow_bulk_ssh_keys)
            UNION
            SELECT g.id FROM "group" g JOIN permitted p ON g.parent_id = p.id
            WHERE NOT g.is_virtual AND (NOT {bulkOnly} OR g.allow_bulk_ssh_keys)
        ) SELECT id AS "Value" FROM permitted
        """);
}
