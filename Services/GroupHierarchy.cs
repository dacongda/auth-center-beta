using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Services;

/// <summary>ParentId is authoritative. TopId and ParentChain are derived, never inputs.</summary>
public static class GroupHierarchy
{
    public static bool IsBuiltIn(Group group) => !group.IsVirtual && group.ParentId == 0 && group.Name == ManagementScope.BuiltInName;

    public static int? RootId(User user)
    {
        if (user.Group is not { Id: > 0, IsVirtual: false } group || user.GroupId != group.Id) return null;
        return group.ParentId == 0 ? group.Id : group.TopId is > 0 ? group.TopId : null;
    }

    // All memberships belong to one root. Clear them together on transfer to another organization.
    public static IQueryable<User> OutOfScopeMemberships(AuthCenterDbContext db) =>
        db.User.Where(u => u.VirtualGroupIds.Length > 0 && (u.Group == null || !db.VirtualGroups.Any(v =>
            v.Id == u.VirtualGroupIds[0] && v.RootGroupId == (u.Group.ParentId == 0 ? u.Group.Id : u.Group.TopId))));

    // Traverse real edges (including the starting group). UNION terminates even on a legacy cycle.
    public static IQueryable<int> AncestorIds(AuthCenterDbContext db, int groupId) => db.Database.SqlQuery<int>($"""
        WITH RECURSIVE ancestors(id, parent_id) AS (
            SELECT id, parent_id FROM "group" WHERE id = {groupId} AND id > 0 AND NOT is_virtual
            UNION
            SELECT g.id, g.parent_id FROM "group" g JOIN ancestors a ON g.id = a.parent_id WHERE NOT g.is_virtual
        ) SELECT id AS "Value" FROM ancestors
        """);

    public static IQueryable<int> SubtreeIds(AuthCenterDbContext db, int groupId, bool requireRoot) => db.Database.SqlQuery<int>($"""
        WITH RECURSIVE managed(id) AS (
            SELECT id FROM "group" WHERE id = {groupId} AND id > 0 AND NOT is_virtual AND (NOT {requireRoot} OR parent_id = 0)
            UNION
            SELECT g.id FROM "group" g JOIN managed p ON g.parent_id = p.id WHERE NOT g.is_virtual
        ) SELECT id AS "Value" FROM managed
        """);

    // Use the same real organization boundary for virtual membership edits and SSH key reads.
    public static IQueryable<User> OrganizationUsers(AuthCenterDbContext db, int rootGroupId)
    {
        var ids = SubtreeIds(db, rootGroupId, requireRoot: true);
        return db.User.Where(u => u.GroupId.HasValue && ids.Contains(u.GroupId.Value));
    }

    public static bool ValidSegment(string name) =>
        !string.IsNullOrWhiteSpace(name) && !name.Contains('/') && !name.Contains('\\');

    public static void SetVirtualChain(VirtualGroup group, Group root)
    {
        group.RootGroupId = root.Id;
        group.TopId = root.Id;
        group.VirtualParentChain = $"{root.Name}/{group.Name}";
    }

    /// <summary>Validate the proposed ancestry before changing the tracked group or any descendant.</summary>
    public static string? Apply(IReadOnlyCollection<Group> groups, Group target, Group input)
    {
        var name = input.Name?.Trim() ?? "";
        if (!ValidSegment(name)) return "群组名不能为空或包含路径分隔符";
        if (IsBuiltIn(target) && (name != target.Name || input.ParentId != 0)) return "内置群组不能改名或移动";
        if (!IsBuiltIn(target) && name == ManagementScope.BuiltInName) return "不能使用内置群组名";
        if (groups.Any(g => g.Id != target.Id && g.Name == name)) return "群组名已存在";
        if (input.ParentId == 0 && !PasswordHash.IsSupported(input.PasswordHashMethod)) return "无效的密码哈希方式";
        var passwordCategories = PasswordPolicy.DefaultRequiredCharacters();
        if (input.ParentId == 0 && (input.PasswordRequiredCharacters is null
            || input.PasswordRequiredCharacters.Except(passwordCategories).Any())) return "无效的密码字符要求";

        var byId = groups.ToDictionary(g => g.Id);
        var ancestors = new Stack<string>();
        var topId = 0;
        HashSet<int> visited = [target.Id];
        for (var id = input.ParentId; id != 0;)
        {
            if (!visited.Add(id)) return "群组不能以自身、下级群组或循环群组为上级";
            if (id < 0 || !byId.TryGetValue(id, out var parent)) return "上级群组不存在";
            if (!ValidSegment(parent.Name)) return "请先修复上级群组的名称";
            ancestors.Push(parent.Name);
            topId = id;
            id = parent.ParentId;
        }

        // Never attach the request graph: IDs, timestamps, navigation objects and caches are server-owned.
        target.Name = name;
        target.DisplayName = input.DisplayName;
        target.DefaultRoles = AccountSecurity.BusinessRoles(input.DefaultRoles);
        target.DisableSignup = input.DisableSignup;
        target.AllowBulkSshKeys = input.AllowBulkSshKeys;
        if (input.ParentId == 0)
        {
            target.RequireInitialPasswordChange = input.RequireInitialPasswordChange;
            // Older clients omit this field when editing unrelated group settings.
            if (input.PasswordHashMethodProvided) target.PasswordHashMethod = input.PasswordHashMethod;
            target.PasswordMinLength = input.PasswordMinLength;
            target.PasswordRequiredCharacters = passwordCategories.Intersect(input.PasswordRequiredCharacters).ToArray();
        }
        target.DefaultApplicationId = input.DefaultApplicationId;
        target.ParentId = input.ParentId;
        target.TopId = topId;
        target.ParentChain = ancestors.Count == 0 ? name : string.Join('/', ancestors) + "/" + name;
        if (target.Id != 0) Propagate(groups, [target]);
        return null;
    }

    /// <summary>Repair all reachable groups, and invalidate stale caches on orphaned/cyclic branches.</summary>
    public static int Refresh(IReadOnlyCollection<Group> groups)
    {
        var physical = groups.Where(g => g is not VirtualGroup).ToList();
        var roots = physical.Where(g => g.ParentId == 0 && g.Id > 0).ToList();
        foreach (var root in roots)
        {
            root.TopId = 0;
            root.ParentChain = ValidSegment(root.Name) ? root.Name : "";
        }
        var reached = Propagate(physical, roots);
        foreach (var group in physical.Where(g => !reached.Contains(g.Id)))
        {
            group.TopId = null;
            group.ParentChain = "";
        }
        var byId = roots.ToDictionary(g => g.Id);
        var invalid = physical.Count(g => g.ParentChain == "");
        foreach (var group in groups.OfType<VirtualGroup>())
        {
            if (byId.TryGetValue(group.RootGroupId, out var root) && root.ParentChain != "" && ValidSegment(group.Name))
                SetVirtualChain(group, root);
            else
            {
                group.TopId = null;
                group.VirtualParentChain = "";
                invalid++;
            }
        }
        return invalid;
    }

    private static HashSet<int> Propagate(IReadOnlyCollection<Group> groups, IEnumerable<Group> roots)
    {
        var children = groups.Where(g => g.Id > 0).ToLookup(g => g.ParentId);
        var queue = new Queue<Group>(roots);
        HashSet<int> reached = [];
        while (queue.TryDequeue(out var parent))
        {
            if (!reached.Add(parent.Id)) continue;
            foreach (var child in children[parent.Id])
            {
                child.TopId = parent.ParentId == 0 ? parent.Id : parent.TopId;
                child.ParentChain = parent.ParentChain != "" && ValidSegment(child.Name)
                    ? $"{parent.ParentChain}/{child.Name}" : "";
                queue.Enqueue(child);
            }
        }
        return reached;
    }
}
