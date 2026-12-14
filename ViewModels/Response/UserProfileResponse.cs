using AuthCenter.Models;
using AuthCenter.Services;

namespace AuthCenter.ViewModels.Response;

// An output allowlist. Never add password hashes, factor secrets, recovery codes or security stamps here.
public sealed class UserProfileResponse
{
    public string Id { get; init; } = "";
    public string Name { get; init; } = "";
    public string Avatar { get; init; } = "";
    public string[] Roles { get; init; } = [];
    public string[] PersonalRoles { get; init; } = [];
    public bool IsAdmin { get; init; }
    public int? GroupId { get; init; }
    public string? Email { get; init; }
    public bool EmailVerified { get; init; }
    public string? Phone { get; init; }
    public bool PhoneVerified { get; init; }
    public string PreferredMfaType { get; init; } = "";
    public bool EnableEmailMfa { get; init; }
    public bool EnablePhoneMfa { get; init; }
    public bool EnableTotpMfa { get; init; }
    public bool IsForbidden { get; init; }
    public int LoginApplication { get; init; }
    public DateTime? CreatedAt { get; init; }
    public DateTime? UpdatedAt { get; init; }

    public static UserProfileResponse FromUser(User user, IEnumerable<string>? roles = null) => new()
    {
        Id = user.Id,
        Name = user.Name,
        Avatar = user.Avatar,
        Roles = (roles ?? user.Roles ?? []).Distinct(StringComparer.Ordinal).ToArray(),
        PersonalRoles = AccountSecurity.BusinessRoles(user.Roles),
        IsAdmin = user.IsAdmin,
        GroupId = user.GroupId,
        Email = user.Email,
        EmailVerified = user.EmailVerified,
        Phone = user.Phone,
        PhoneVerified = user.PhoneVerified,
        PreferredMfaType = user.PreferredMfaType,
        EnableEmailMfa = user.EnableEmailMfa,
        EnablePhoneMfa = user.EnablePhoneMfa,
        EnableTotpMfa = user.EnableTotpMfa,
        IsForbidden = user.IsForbidden,
        LoginApplication = user.LoginApplication,
        CreatedAt = user.CreatedAt,
        UpdatedAt = user.UpdatedAt,
    };
}
