using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;
using System.Globalization;
using System.Text;

namespace AuthCenter.Services;

public static class PasswordPolicy
{
    public const int DefaultMinLength = 8;
    public const string BootstrapPassword = "rootroot";

    public sealed record Settings(int MinimumLength, string[] RequiredCharacters);

    public static string[] DefaultRequiredCharacters() => ["uppercase", "lowercase", "digit", "special"];
    public static Settings DefaultSettings() => new(DefaultMinLength, DefaultRequiredCharacters());

    public static async Task<Settings> SettingsAsync(AuthCenterDbContext db, int? groupId)
    {
        if (groupId is not > 0) return DefaultSettings();
        return await (from physicalGroup in db.PhysicalGroups
                      join root in db.PhysicalGroups on (physicalGroup.ParentId == 0 ? (int?)physicalGroup.Id : physicalGroup.TopId) equals (int?)root.Id
                      where physicalGroup.Id == groupId && root.ParentId == 0
                      select new Settings(root.PasswordMinLength, root.PasswordRequiredCharacters)).FirstOrDefaultAsync() ?? DefaultSettings();
    }

    public static async Task<int> MinimumLengthAsync(AuthCenterDbContext db, int? groupId) =>
        (await SettingsAsync(db, groupId)).MinimumLength;

    public static bool IsBootstrapPassword(User user) => user.Id == "admin" && MatchesCurrent(user, BootstrapPassword);

    public static bool RequiresChange(User user, Group root) => user.PasswordIsInitial
        && (root.RequireInitialPasswordChange || IsBootstrapPassword(user));

    public static void Validate(string? password, int minimumLength, User? currentUser = null, string[]? requiredCharacters = null)
    {
        if (string.IsNullOrWhiteSpace(password))
            throw new ValidationException("密码不能为空");
        if (Encoding.UTF8.GetByteCount(password) > 72)
            throw new ValidationException("密码过长，请缩短后重试。");
        if (string.Equals(password, BootstrapPassword, StringComparison.OrdinalIgnoreCase))
            throw new ValidationException("请选择其他密码。");

        var length = 0;
        var upper = false;
        var lower = false;
        var digit = false;
        var special = false;
        foreach (var rune in password.EnumerateRunes())
        {
            length++;
            switch (rune.Value)
            {
                case >= 'A' and <= 'Z': upper = true; break;
                case >= 'a' and <= 'z': lower = true; break;
                case >= '0' and <= '9': digit = true; break;
                default:
                    special |= Rune.GetUnicodeCategory(rune) is UnicodeCategory.ConnectorPunctuation
                        or UnicodeCategory.DashPunctuation or UnicodeCategory.OpenPunctuation or UnicodeCategory.ClosePunctuation
                        or UnicodeCategory.InitialQuotePunctuation or UnicodeCategory.FinalQuotePunctuation or UnicodeCategory.OtherPunctuation
                        or UnicodeCategory.MathSymbol or UnicodeCategory.CurrencySymbol or UnicodeCategory.ModifierSymbol or UnicodeCategory.OtherSymbol;
                    break;
            }
        }
        if (length < minimumLength)
            throw new ValidationException($"密码至少包含 {minimumLength} 个字符。");
        requiredCharacters ??= DefaultRequiredCharacters();
        var missing = requiredCharacters.Select(category => category switch
        {
            "uppercase" when !upper => "大写字母",
            "lowercase" when !lower => "小写字母",
            "digit" when !digit => "数字",
            "special" when !special => "特殊符号",
            _ => null,
        }).OfType<string>().ToArray();
        if (missing.Length != 0)
            throw new ValidationException($"密码还须包含：{string.Join("、", missing)}");
        if (currentUser is not null && MatchesCurrent(currentUser, password))
            throw new ValidationException("新密码不能与当前密码相同");
    }

    private static bool MatchesCurrent(User user, string password)
    {
        if (string.IsNullOrEmpty(user.Password)) return false;
        try { return user.VerifyPassword(password); }
        catch (BCrypt.Net.SaltParseException) { return false; }
    }
}
