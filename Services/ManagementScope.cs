using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Services;

/// <summary>Console privileges are derived from the current account and its direct group, never from business roles.</summary>
public sealed class ManagementScope
{
    public const string BuiltInName = "built-in";
    public const string PlatformRole = "platform-admin";
    public const string PlatformPolicy = "PlatformAdministration";

    private readonly int? _groupId;
    public bool IsPlatform { get; }
    public bool IsAdmin { get; }
    public int? ManagementGroupId => IsAdmin && !IsPlatform ? _groupId : null;
    public string[] ConsoleRoles => IsPlatform ? ["admin", PlatformRole] : IsAdmin ? ["admin"] : ["user"];

    private ManagementScope(User? user)
    {
        if (user is not { IsForbidden: false, Group: { Id: > 0, IsVirtual: false } group } || user.GroupId != group.Id) return;
        _groupId = group.Id;
        IsAdmin = user.IsAdmin && group.ParentId == 0;
        IsPlatform = IsAdmin && GroupHierarchy.IsBuiltIn(group);
    }

    public static ManagementScope For(User? user) => new(user);
    public static ManagementScope Current(HttpContext? context) => For(context?.Items["user"] as User);

    // A stale TopId or a similarly named path must never confer access to another organization.
    private IQueryable<int> ManagedIds(AuthCenterDbContext db) => GroupHierarchy.SubtreeIds(db, _groupId ?? 0, requireRoot: true);

    public IQueryable<Group> Groups(AuthCenterDbContext db)
    {
        if (IsPlatform) return db.PhysicalGroups;
        if (_groupId is not int id) return db.PhysicalGroups.Where(_ => false);
        // Account settings only need the user's own ancestry to display inherited roles.
        var ids = IsAdmin ? ManagedIds(db) : GroupHierarchy.AncestorIds(db, id);
        return db.PhysicalGroups.Where(g => ids.Contains(g.Id));
    }

    // Organization administrators may maintain physical subgroups inside their own organization,
    // but the top-level organization itself (rename, move, delete, settings) stays platform-managed.
    public IQueryable<Group> ManageablePhysicalGroups(AuthCenterDbContext db)
    {
        if (IsPlatform) return db.PhysicalGroups;
        if (!IsAdmin) return db.PhysicalGroups.Where(_ => false);
        var ids = ManagedIds(db);
        return db.PhysicalGroups.Where(g => g.ParentId != 0 && ids.Contains(g.Id));
    }

    public IQueryable<User> Users(AuthCenterDbContext db)
    {
        if (IsPlatform) return db.User;
        if (!IsAdmin) return db.User.Where(_ => false);
        var ids = ManagedIds(db);
        return db.User.Where(u => u.GroupId.HasValue && ids.Contains(u.GroupId.Value));
    }

    public Task<bool> CanAssignAsync(AuthCenterDbContext db, int? groupId)
    {
        if (!IsAdmin) return Task.FromResult(false);
        if (groupId is not > 0) return Task.FromResult(IsPlatform);
        return Groups(db).AnyAsync(g => g.Id == groupId);
    }

    public IQueryable<VirtualGroup> VirtualGroups(AuthCenterDbContext db)
    {
        var groups = db.VirtualGroups.Where(g => !g.RootGroup.IsVirtual && g.RootGroup.ParentId == 0);
        return IsPlatform ? groups : groups.Where(g => g.RootGroupId == ManagementGroupId);
    }

    public IQueryable<Application> Applications(AuthCenterDbContext db)
    {
        if (IsPlatform) return db.Application;
        if (!IsAdmin) return db.Application.Where(_ => false);
        var ids = ManagedIds(db);
        // Login authorization is not ownership. A shared client (including its secret) is platform-only.
        var virtualIds = VirtualGroups(db).Select(g => g.Id);
        return db.Application.Where(app => (app.GroupIds.Length > 0 || app.VirtualGroupIds.Length > 0)
            && app.GroupIds.All(id => ids.Contains(id)) && app.VirtualGroupIds.All(id => virtualIds.Contains(id))
            && !db.Group.Any(g => g.DefaultApplicationId == app.Id && !ids.Contains(g.Id)));
    }
}
