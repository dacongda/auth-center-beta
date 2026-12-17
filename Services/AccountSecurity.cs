using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.ViewModels.Request;
using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;
using System.Security.Claims;

namespace AuthCenter.Services;

/// <summary>The account write allowlist and the shared account-generation checks.</summary>
public static class AccountSecurity
{
    public static bool IsCurrent(User? user, string? stamp) =>
        user is { IsForbidden: false }
        && !string.IsNullOrWhiteSpace(stamp)
        && !string.IsNullOrWhiteSpace(user.SecurityStamp)
        && string.Equals(user.SecurityStamp, stamp, StringComparison.Ordinal);

    public static bool CanUpdate(ClaimsPrincipal caller, string userId) =>
        caller.Identity?.IsAuthenticated == true
        && (caller.IsInRole("admin") || string.Equals(caller.Identity.Name, userId, StringComparison.Ordinal));

    public static string HashPassword(string password, int minimumLength = PasswordPolicy.DefaultMinLength, User? currentUser = null,
        string[]? requiredCharacters = null)
    {
        PasswordPolicy.Validate(password, minimumLength, currentUser, requiredCharacters);
        // Import/API input is always plaintext, even when it happens to look like a BCrypt hash.
        return BCrypt.Net.BCrypt.HashPassword(password);
    }

    public static string? NormalizeContact(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    public static string[] NormalizeRoles(IEnumerable<string>? roles) => (roles ?? [])
        .Where(role => !string.IsNullOrWhiteSpace(role))
        .Select(role => role.Trim()).Distinct(StringComparer.Ordinal).ToArray();

    internal static bool IsBusinessRole(string role) =>
        !string.Equals(role, "admin", StringComparison.OrdinalIgnoreCase)
        && !string.Equals(role, "user", StringComparison.OrdinalIgnoreCase)
        && !string.Equals(role, ManagementScope.PlatformRole, StringComparison.OrdinalIgnoreCase);

    public static string[] BusinessRoles(IEnumerable<string>? roles) =>
        NormalizeRoles(roles).Where(IsBusinessRole).ToArray();

    public static string[] EffectiveRoles(User user, IEnumerable<string>? inheritedRoles = null) =>
        BusinessRoles((user.Roles ?? []).Concat(inheritedRoles ?? []))
            .Append(ManagementScope.For(user).IsAdmin ? "admin" : "user").ToArray();

    internal static Task<List<Group>> RoleGroupsAsync(AuthCenterDbContext db, int groupId)
    {
        var ids = GroupHierarchy.AncestorIds(db, groupId);
        return db.Group.AsNoTracking().Where(g => ids.Contains(g.Id)).OrderBy(g => g.Id)
            .Select(g => new Group { Id = g.Id, Name = g.Name, ParentId = g.ParentId, DefaultRoles = g.DefaultRoles })
            .ToListAsync();
    }

    public static async Task<string[]> EffectiveRolesAsync(AuthCenterDbContext db, User user)
    {
        if (user.GroupId is not int groupId) return EffectiveRoles(user);
        var groups = await RoleGroupsAsync(db, groupId);
        return EffectiveRoles(user, groups.SelectMany(g => g.DefaultRoles));
    }

    public static User Create(CreateUserRequest request, int minimumLength = PasswordPolicy.DefaultMinLength, string[]? requiredCharacters = null) => new()
    {
        Id = request.Id,
        Name = request.Name,
        Password = HashPassword(request.Password, minimumLength, requiredCharacters: requiredCharacters),
        PasswordIsInitial = true,
        Roles = BusinessRoles(request.Roles),
        IsAdmin = request.IsAdmin,
        IsForbidden = request.IsForbidden,
        Email = NormalizeContact(request.Email),
        Phone = NormalizeContact(request.Phone),
        GroupId = request.GroupId is > 0 ? request.GroupId : null,
        CreatedAt = DateTime.UtcNow,
        UpdatedAt = DateTime.UtcNow,
    };

    /// <returns>Whether authorization/credential state changed and all existing sessions must be revoked.</returns>
    public static bool ApplyUpdate(User target, UpdateUserRequest request, ClaimsPrincipal caller,
        int minimumLength = PasswordPolicy.DefaultMinLength, string[]? requiredCharacters = null)
    {
        if (!CanUpdate(caller, target.Id) || !string.Equals(request.Id, target.Id, StringComparison.Ordinal))
            throw new UnauthorizedAccessException("无权修改");
        if (string.IsNullOrWhiteSpace(request.Name)) throw new ValidationException("用户名不能为空");
        if (!string.IsNullOrEmpty(request.NewPassword) && !caller.IsInRole("admin"))
            throw new UnauthorizedAccessException("只有管理员可以重设密码");
        var passwordHash = string.IsNullOrEmpty(request.NewPassword) ? null : HashPassword(request.NewPassword, minimumLength, target, requiredCharacters);

        // Self-service callers may change ONLY their display name through this endpoint.
        target.Name = request.Name;
        target.UpdatedAt = DateTime.UtcNow;
        if (!caller.IsInRole("admin")) return false;

        var securityChanged = false;
        if (passwordHash is not null)
        {
            target.Password = passwordHash;
            target.PasswordIsInitial = true;
            securityChanged = true;
        }
        if (request.Roles is not null)
        {
            var roles = BusinessRoles(request.Roles);
            securityChanged |= !(target.Roles ?? []).ToHashSet(StringComparer.Ordinal).SetEquals(roles);
            target.Roles = roles;
        }
        if (request.IsAdmin.HasValue)
        {
            securityChanged |= target.IsAdmin != request.IsAdmin.Value;
            target.IsAdmin = request.IsAdmin.Value;
        }
        if (request.IsForbidden.HasValue)
        {
            securityChanged |= target.IsForbidden != request.IsForbidden.Value;
            target.IsForbidden = request.IsForbidden.Value;
        }
        if (request.GroupIdProvided)
        {
            var groupId = request.GroupId is > 0 ? request.GroupId : null;
            securityChanged |= target.GroupId != groupId;
            target.GroupId = groupId;
        }
        if (request.EmailProvided && !string.Equals(target.Email, NormalizeContact(request.Email), StringComparison.Ordinal))
        {
            target.Email = NormalizeContact(request.Email);
            target.EmailVerified = false;
            target.EnableEmailMfa = false;
            if (target.PreferredMfaType == "Email") target.PreferredMfaType = "";
            securityChanged = true;
        }
        if (request.PhoneProvided && !string.Equals(target.Phone, NormalizeContact(request.Phone), StringComparison.Ordinal))
        {
            target.Phone = NormalizeContact(request.Phone);
            target.PhoneVerified = false;
            target.EnablePhoneMfa = false;
            if (target.PreferredMfaType is "SMS" or "Phone") target.PreferredMfaType = "";
            securityChanged = true;
        }
        if (securityChanged) target.SecurityStamp = Guid.NewGuid().ToString("N");
        return securityChanged;
    }
}
