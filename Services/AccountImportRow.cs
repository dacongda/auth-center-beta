using AuthCenter.Models;
using AuthCenter.ViewModels.Request;
using System.ComponentModel.DataAnnotations;
using System.Security.Claims;

namespace AuthCenter.Services;

/// <summary>Only these spreadsheet columns can become account mutations. Empty cells are omissions, not resets.</summary>
public sealed class AccountImportRow
{
    public static readonly IReadOnlySet<string> AllowedColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "Id", "Name", "Password", "Email", "Phone", "Roles", "IsAdmin", "IsForbidden"
    };

    public string Id { get; private init; } = "";
    public string? Name { get; private init; }
    public string? Password { get; private init; }
    public string? Email { get; private init; }
    public string? Phone { get; private init; }
    public string[]? Roles { get; private init; }
    public bool? IsAdmin { get; private init; }
    public bool? IsForbidden { get; private init; }

    public static AccountImportRow Parse(IReadOnlyDictionary<string, string?> cells)
    {
        if (cells.Keys.Any(key => !AllowedColumns.Contains(key)))
            throw new ValidationException("包含不允许导入的列");
        var values = new Dictionary<string, string?>(cells, StringComparer.OrdinalIgnoreCase);
        string? Value(string key, bool trim = true)
        {
            var value = values.GetValueOrDefault(key);
            return string.IsNullOrWhiteSpace(value) ? null : trim ? value.Trim() : value;
        }
        bool? Boolean(string key)
        {
            var value = Value(key);
            if (value is null) return null;
            return value.ToUpperInvariant() switch
            {
                "T" or "TRUE" or "1" => true,
                "F" or "FALSE" or "0" => false,
                _ => throw new ValidationException($"{key}必须为true/false或T/F")
            };
        }
        var email = Value("Email");
        var phone = Value("Phone");
        if (email is not null && !new EmailAddressAttribute().IsValid(email))
            throw new ValidationException("邮箱格式错误");
        if (phone is not null && !new PhoneAttribute().IsValid(phone))
            throw new ValidationException("手机号格式错误");
        var roles = Value("Roles");
        return new AccountImportRow
        {
            Id = Value("Id") ?? throw new ValidationException("用户ID不能为空"),
            Name = Value("Name"),
            Password = Value("Password", trim: false),
            Email = email,
            Phone = phone,
            Roles = roles is null ? null : roles == "[]" ? [] : AccountSecurity.NormalizeRoles(roles.Split(',')),
            IsAdmin = Boolean("IsAdmin"),
            IsForbidden = Boolean("IsForbidden"),
        };
    }

    public User Create(int? groupId)
    {
        if (string.IsNullOrWhiteSpace(Name)) throw new ValidationException("新增用户必须提供Name");
        return AccountSecurity.Create(new CreateUserRequest
        {
            Id = Id,
            Name = Name,
            Password = Password ?? "",
            Email = Email,
            Phone = Phone,
            Roles = Roles ?? [],
            IsAdmin = IsAdmin ?? false,
            IsForbidden = IsForbidden ?? false,
            GroupId = groupId,
        });
    }

    public bool ApplyTo(User user, int? groupId, ClaimsPrincipal caller, bool groupIdProvided = false)
    {
        // Validate/hash before mutating the tracked account, and never copy defaults over MFA/credential state.
        var passwordHash = Password is null ? null : AccountSecurity.HashPassword(Password);
        var request = new UpdateUserRequest
        {
            Id = Id,
            Name = Name ?? user.Name,
            Roles = Roles,
            IsAdmin = IsAdmin,
            IsForbidden = IsForbidden,
        };
        if (groupIdProvided) request.GroupId = groupId;
        if (Email is not null) request.Email = Email;
        if (Phone is not null) request.Phone = Phone;
        var changed = AccountSecurity.ApplyUpdate(user, request, caller);
        if (passwordHash is not null)
        {
            user.Password = passwordHash;
            user.SecurityStamp = Guid.NewGuid().ToString("N");
            changed = true;
        }
        return changed;
    }
}
