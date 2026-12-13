using AuthCenter.Models;
using AuthCenter.ViewModels.Request;
using System.Security.Cryptography;
using System.Text;

namespace AuthCenter.Utils;

public static class MfaPolicy
{
    public static string[] AllowedFactors(User user, string firstFactor)
    {
        var factors = new List<string>();
        if (user.EnableTotpMfa && !string.IsNullOrEmpty(user.TotpSecret)) factors.Add("TOTP");
        if (user.EnableEmailMfa && !string.IsNullOrWhiteSpace(user.Email) && firstFactor != "Email") factors.Add("Email");
        if (user.EnablePhoneMfa && !string.IsNullOrWhiteSpace(user.Phone) && firstFactor != "SMS") factors.Add("SMS");
        if (!string.IsNullOrEmpty(user.RecoveryCode)) factors.Add("RecoveryCode");
        return [.. factors];
    }

    public static bool IsCurrent(CachedUser? ticket, User? user) => ticket is not null && user is not null
        && !user.IsForbidden && ticket.Id == user.Id && !string.IsNullOrEmpty(ticket.SecurityStamp)
        && ticket.SecurityStamp == user.SecurityStamp;

    public static bool VerifyRecoveryCode(string code, string stored)
    {
        if (string.IsNullOrWhiteSpace(code) || string.IsNullOrEmpty(stored)) return false;
        // Legacy plaintext codes are accepted once and atomically removed by the caller.
        if (stored.StartsWith("$2", StringComparison.Ordinal))
        {
            try { return BCrypt.Net.BCrypt.Verify(code, stored); }
            catch { return false; }
        }
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(code), Encoding.UTF8.GetBytes(stored));
    }
}
