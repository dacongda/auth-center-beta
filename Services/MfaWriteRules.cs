using AuthCenter.Models;
using System.Linq.Expressions;

namespace AuthCenter.Services;

/// <summary>Expressions intentionally read the database row, never a cached MFA/recovery-code snapshot.</summary>
public static class MfaWriteRules
{
    public static Expression<Func<User, bool>> CurrentAccount(string id, string stamp) =>
        user => user.Id == id && user.SecurityStamp == stamp && !user.IsForbidden;

    public static Expression<Func<User, string>> RecoveryCodeAfterDisable(string type) => user =>
        (user.EnableTotpMfa && type != "TOTP") || (user.EnableEmailMfa && type != "Email") || (user.EnablePhoneMfa && type != "SMS")
            ? user.RecoveryCode : "";
}
