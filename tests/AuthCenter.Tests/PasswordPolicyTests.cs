using AuthCenter.Models;
using AuthCenter.Services;
using System.ComponentModel.DataAnnotations;
using Xunit;

namespace AuthCenter.Tests;

public sealed class PasswordPolicyTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("Aa1!abc")]
    [InlineData("lowercase12345!")]
    [InlineData("UPPERCASE12345!")]
    [InlineData("NoDigits!")]
    [InlineData("NoSymbol42　 ")]
    [InlineData("Aa1中文中文中")]
    public void Strength_rejects_short_passwords_and_missing_character_classes(string? password)
        => Assert.Throws<ValidationException>(() => PasswordPolicy.Validate(password, PasswordPolicy.DefaultMinLength));

    [Theory]
    [InlineData("Aa1!abcd")]
    [InlineData("Aa1！中文中文")]
    [InlineData("Aa1😀😀😀😀😀")]
    public void Eight_characters_with_all_required_classes_are_sufficient(string password)
        => PasswordPolicy.Validate(password, new Group { Name = "org" }.PasswordMinLength);

    [Fact]
    public void Unicode_character_minimum_and_bcrypt_utf8_limit_are_independent()
    {
        var password = "Aa1" + new string('x', 53) + "😀😀😀😀";
        PasswordPolicy.Validate(password, 60); // 60 Unicode scalars, 64 UTF-16 units, 72 UTF-8 bytes.
        Assert.Throws<ValidationException>(() => PasswordPolicy.Validate(password, 61));
        Assert.Throws<ValidationException>(() => PasswordPolicy.Validate(password + "x", 60));
        PasswordPolicy.Validate("Aa1!" + new string('x', 60), 64);
    }

    [Fact]
    public void Configured_character_rules_can_be_selected_independently_or_cleared()
    {
        PasswordPolicy.Validate("abcdefgh", 8, requiredCharacters: ["lowercase"]);
        PasswordPolicy.Validate("abcdefgh", 8, requiredCharacters: []);
        Assert.Throws<ValidationException>(() => PasswordPolicy.Validate("abcdefgh", 8, requiredCharacters: ["digit"]));
        Assert.Throws<ValidationException>(() => PasswordPolicy.Validate("abc", 8, requiredCharacters: []));
    }

    [Fact]
    public void System_default_and_current_password_are_rejected()
    {
        const string current = "Unique-current-42";
        var user = new User { Password = BCrypt.Net.BCrypt.HashPassword(current, 4) };
        Assert.Throws<ValidationException>(() => PasswordPolicy.Validate(current, 12, user));
        Assert.Throws<ValidationException>(() => PasswordPolicy.Validate("ROOTROOT", 12));
        PasswordPolicy.Validate("Unique-replacement-42", 12, user);
    }

    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, false)]
    public void Only_initial_passwords_are_affected_by_the_group_switch(bool initial, bool required, bool expected)
    {
        var user = new User { Id = "member", PasswordIsInitial = initial };
        var group = new Group { Name = "org", RequireInitialPasswordChange = required };
        Assert.Equal(expected, PasswordPolicy.RequiresChange(user, group));
    }

    [Fact]
    public void Built_in_admin_bootstrap_password_requires_change_even_when_policy_is_disabled()
    {
        var user = new User { Id = "admin", PasswordIsInitial = true,
            Password = BCrypt.Net.BCrypt.HashPassword(PasswordPolicy.BootstrapPassword, 4) };
        var group = new Group { Name = "built-in", RequireInitialPasswordChange = false };
        Assert.True(PasswordPolicy.RequiresChange(user, group));

        user.Password = BCrypt.Net.BCrypt.HashPassword("Admin-reset-test-42", 4);
        Assert.False(PasswordPolicy.RequiresChange(user, group));
    }
}
