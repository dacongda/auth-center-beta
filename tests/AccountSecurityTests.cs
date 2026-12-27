using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels.Request;
using AuthCenter.ViewModels.Response;
using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using System.Text.Json;
using Xunit;

namespace AuthCenter.Tests;

// Pure in-memory regression tests. No application host, database, Redis, HTTP or real credentials.
public sealed class AccountSecurityTests
{
    private static ClaimsPrincipal Caller(string id, string role) => new(new ClaimsIdentity(new[]
    {
        new Claim(ClaimTypes.Name, id), new Claim(ClaimTypes.Role, role),
    }, "account-tests"));

    private static User Account() => new()
    {
        Id = "alice", Name = "Alice", GroupId = 42, Roles = ["reports"],
        Email = "old@example.test", Phone = "+8613800000000", EmailVerified = true, PhoneVerified = true,
        EnableEmailMfa = true, EnablePhoneMfa = true, EnableTotpMfa = true, PreferredMfaType = "Email",
        TotpSecret = "test-factor-secret", RecoveryCode = "test-recovery-hash", Password = "unchanged-test-hash",
        SecurityStamp = "old-generation",
    };

    [Fact]
    public void Ordinary_user_can_change_only_own_name_not_promote_or_change_security_fields()
    {
        var user = Account();
        var request = new UpdateUserRequest
        {
            Id = user.Id, Name = "New name", IsAdmin = true, IsForbidden = true,
            Roles = ["admin"], GroupId = 999, Email = "attacker@example.test", Phone = "+8613900000000",
        };
        var changed = AccountSecurity.ApplyUpdate(user, request, Caller(user.Id, "user"));
        Assert.False(changed);
        Assert.Equal("New name", user.Name);
        Assert.False(user.IsAdmin);
        Assert.False(user.IsForbidden);
        Assert.Equal(new[] { "reports" }, user.Roles);
        Assert.Equal(42, user.GroupId);
        Assert.Equal("old@example.test", user.Email);
        Assert.Equal("+8613800000000", user.Phone);
        Assert.True(user.EmailVerified && user.PhoneVerified && user.EnableEmailMfa && user.EnablePhoneMfa && user.EnableTotpMfa);
        Assert.Equal("old-generation", user.SecurityStamp);
    }

    [Fact]
    public void Only_admin_can_reset_password_and_invalidate_sessions()
    {
        var user = Account();
        var request = new UpdateUserRequest { Id = user.Id, Name = user.Name, NewPassword = "New-test-password-42" };
        Assert.Throws<UnauthorizedAccessException>(() => AccountSecurity.ApplyUpdate(user, request, Caller(user.Id, "user")));
        Assert.Equal("unchanged-test-hash", user.Password);
        Assert.False(user.PasswordIsInitial);
        Assert.True(AccountSecurity.ApplyUpdate(user, request, Caller("operator", "admin")));
        Assert.True(user.VerifyPassword(request.NewPassword));
        Assert.True(user.PasswordIsInitial);
        Assert.False(AccountSecurity.IsCurrent(user, "old-generation"));
        Assert.True(user.EnableTotpMfa);
    }

    [Fact]
    public void Account_creation_and_resets_apply_the_supplied_minimum_length()
    {
        const string password = "Strong-Pass-42";
        var request = new CreateUserRequest { Id = "alice", Name = "Alice", Password = password };
        Assert.Throws<ValidationException>(() => AccountSecurity.Create(request, PasswordPolicy.DefaultSettings(20)));
        var user = AccountSecurity.Create(request, PasswordPolicy.DefaultSettings(12));
        Assert.True(user.PasswordIsInitial);

        var target = Account();
        var reset = new UpdateUserRequest { Id = target.Id, Name = target.Name, NewPassword = password };
        Assert.Throws<ValidationException>(() => AccountSecurity.ApplyUpdate(target, reset, Caller("operator", "admin"), PasswordPolicy.DefaultSettings(20)));
        Assert.Equal("unchanged-test-hash", target.Password);
        Assert.Equal("old-generation", target.SecurityStamp);
        Assert.False(target.PasswordIsInitial);
    }

    [Fact]
    public void Ordinary_user_cannot_modify_someone_else()
    {
        var target = Account();
        Assert.False(AccountSecurity.CanUpdate(Caller("bob", "user"), target.Id));
        Assert.Throws<UnauthorizedAccessException>(() => AccountSecurity.ApplyUpdate(target,
            new UpdateUserRequest { Id = target.Id, Name = "Not allowed" }, Caller("bob", "user")));
        Assert.Equal("Alice", target.Name);
    }

    [Fact]
    public void Unauthenticated_identity_cannot_use_admin_role()
    {
        var caller = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.Role, "admin") }));
        Assert.False(AccountSecurity.CanUpdate(caller, "alice"));
    }

    [Fact]
    public void Admin_can_demote_and_custom_or_inherited_admin_role_cannot_restore_platform_privilege()
    {
        var user = Account();
        user.IsAdmin = true;
        user.Roles = ["admin", "reports"];
        Assert.True(AccountSecurity.ApplyUpdate(user, new UpdateUserRequest
        {
            Id = user.Id, Name = user.Name, IsAdmin = false,
        }, Caller("operator", "admin")));
        Assert.False(user.IsAdmin);
        Assert.NotEqual("old-generation", user.SecurityStamp);
        var roles = AccountSecurity.EffectiveRoles(user, ["admin", "ADMIN", "group-role"]);
        Assert.DoesNotContain("admin", roles);
        Assert.DoesNotContain("ADMIN", roles);
        Assert.Contains("user", roles);
        Assert.Contains("reports", roles);
        Assert.Contains("group-role", roles);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Omitted_admin_fields_preserve_security_state_in_both_json_serializers(bool newtonsoft)
    {
        const string json = "{\"Id\":\"alice\",\"Name\":\"Renamed\"}";
        var request = newtonsoft
            ? Newtonsoft.Json.JsonConvert.DeserializeObject<UpdateUserRequest>(json)!
            : JsonSerializer.Deserialize<UpdateUserRequest>(json)!;
        var user = Account();
        user.IsAdmin = true;
        user.IsForbidden = true;
        Assert.False(request.GroupIdProvided || request.EmailProvided || request.PhoneProvided);
        Assert.Null(request.IsAdmin);
        Assert.Null(request.IsForbidden);
        Assert.Null(request.Roles);
        Assert.False(AccountSecurity.ApplyUpdate(user, request, Caller("operator", "admin")));
        Assert.Equal("Renamed", user.Name);
        Assert.True(user.IsAdmin && user.IsForbidden && user.EnableTotpMfa && user.EnableEmailMfa && user.EnablePhoneMfa);
        Assert.Equal("unchanged-test-hash", user.Password);
        Assert.Equal("test-factor-secret", user.TotpSecret);
        Assert.Equal("test-recovery-hash", user.RecoveryCode);
        Assert.Equal("old-generation", user.SecurityStamp);
        Assert.Equal(42, user.GroupId);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Explicit_admin_contact_clear_unverifies_and_disables_only_corresponding_factors(bool newtonsoft)
    {
        const string json = "{\"Id\":\"alice\",\"Name\":\"Alice\",\"Email\":null,\"Phone\":null,\"GroupId\":null}";
        var request = newtonsoft
            ? Newtonsoft.Json.JsonConvert.DeserializeObject<UpdateUserRequest>(json)!
            : JsonSerializer.Deserialize<UpdateUserRequest>(json)!;
        var user = Account();
        Assert.True(request.EmailProvided && request.PhoneProvided && request.GroupIdProvided);
        Assert.True(AccountSecurity.ApplyUpdate(user, request, Caller("operator", "admin")));
        Assert.Null(user.Email);
        Assert.Null(user.Phone);
        Assert.Null(user.GroupId);
        Assert.False(user.EmailVerified || user.PhoneVerified || user.EnableEmailMfa || user.EnablePhoneMfa);
        Assert.Equal("", user.PreferredMfaType);
        Assert.True(user.EnableTotpMfa);
        Assert.Equal("test-factor-secret", user.TotpSecret);
        Assert.Equal("test-recovery-hash", user.RecoveryCode);
        Assert.NotEqual("old-generation", user.SecurityStamp);
    }

    [Fact]
    public void Admin_contact_edit_does_not_mark_new_address_verified()
    {
        var user = Account();
        Assert.True(AccountSecurity.ApplyUpdate(user, new UpdateUserRequest
        {
            Id = user.Id, Name = user.Name, Email = "new@example.test",
        }, Caller("operator", "admin")));
        Assert.Equal("new@example.test", user.Email);
        Assert.False(user.EmailVerified || user.EnableEmailMfa);
        Assert.True(user.PhoneVerified && user.EnablePhoneMfa && user.EnableTotpMfa);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Security_and_presence_fields_are_not_bindable_from_account_update_payload(bool newtonsoft)
    {
        const string json = "{\"Id\":\"alice\",\"Name\":\"Alice\",\"Password\":\"new-password\",\"PasswordIsInitial\":true,\"TotpSecret\":\"new-secret\",\"RecoveryCode\":\"new-code\",\"SecurityStamp\":\"new-generation\",\"EmailProvided\":true,\"GroupIdProvided\":true}";
        var request = newtonsoft
            ? Newtonsoft.Json.JsonConvert.DeserializeObject<UpdateUserRequest>(json)!
            : JsonSerializer.Deserialize<UpdateUserRequest>(json)!;
        var user = Account();
        Assert.False(request.EmailProvided || request.GroupIdProvided);
        Assert.False(AccountSecurity.ApplyUpdate(user, request, Caller("operator", "admin")));
        Assert.Equal("unchanged-test-hash", user.Password);
        Assert.False(user.PasswordIsInitial);
        Assert.Equal("test-factor-secret", user.TotpSecret);
        Assert.Equal("test-recovery-hash", user.RecoveryCode);
        Assert.Equal("old-generation", user.SecurityStamp);
        Assert.Equal(42, user.GroupId);
    }

    [Fact]
    public void Disabled_and_old_or_unversioned_cached_credentials_are_rejected()
    {
        var user = Account();
        Assert.True(AccountSecurity.IsCurrent(user, "old-generation"));
        Assert.False(AccountSecurity.IsCurrent(user, null));
        Assert.False(AccountSecurity.IsCurrent(user, ""));
        Assert.False(AccountSecurity.IsCurrent(user, " "));
        Assert.False(AccountSecurity.IsCurrent(user, "other-generation"));
        Assert.False(AccountSecurity.IsCurrent(null, "old-generation"));
        user.IsForbidden = true;
        Assert.False(AccountSecurity.IsCurrent(user, "old-generation"));
    }

    [Fact]
    public void Disable_and_reenable_each_rotate_generation_and_never_revive_old_tokens()
    {
        var user = Account();
        var caller = Caller("operator", "admin");
        Assert.True(AccountSecurity.ApplyUpdate(user, new UpdateUserRequest { Id = user.Id, Name = user.Name, IsForbidden = true }, caller));
        var disabledStamp = user.SecurityStamp;
        Assert.NotEqual("old-generation", disabledStamp);
        Assert.False(AccountSecurity.IsCurrent(user, disabledStamp));
        Assert.True(AccountSecurity.ApplyUpdate(user, new UpdateUserRequest { Id = user.Id, Name = user.Name, IsForbidden = false }, caller));
        Assert.NotEqual(disabledStamp, user.SecurityStamp);
        Assert.False(AccountSecurity.IsCurrent(user, "old-generation"));
        Assert.False(AccountSecurity.IsCurrent(user, disabledStamp));
        Assert.True(AccountSecurity.IsCurrent(user, user.SecurityStamp));
    }

    [Fact]
    public void Recreating_same_public_id_does_not_reuse_security_generation()
    {
        var oldUser = new User { Id = "reused", Name = "Old owner" };
        var recreated = new User { Id = "reused", Name = "New owner" };
        Assert.NotEmpty(oldUser.SecurityStamp);
        Assert.NotEqual(oldUser.SecurityStamp, recreated.SecurityStamp);
        Assert.False(AccountSecurity.IsCurrent(recreated, oldUser.SecurityStamp));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Profile_dto_and_raw_user_never_serialize_credentials_or_generation(bool newtonsoft)
    {
        var user = Account();
        var profile = UserProfileResponse.FromUser(user);
        var profileJson = newtonsoft ? Newtonsoft.Json.JsonConvert.SerializeObject(profile) : JsonSerializer.Serialize(profile);
        var userJson = newtonsoft ? Newtonsoft.Json.JsonConvert.SerializeObject(user) : JsonSerializer.Serialize(user);
        foreach (var json in new[] { profileJson, userJson })
        {
            using var document = JsonDocument.Parse(json);
            var propertyNames = document.RootElement.EnumerateObject().Select(property => property.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain("Password", propertyNames);
            Assert.DoesNotContain("PasswordHashMethod", propertyNames);
            Assert.DoesNotContain("PasswordSalt", propertyNames);
            Assert.DoesNotContain("PasswordIsInitial", propertyNames);
            Assert.DoesNotContain("TotpSecret", propertyNames);
            Assert.DoesNotContain("RecoveryCode", propertyNames);
            Assert.DoesNotContain("SecurityStamp", propertyNames);
            Assert.DoesNotContain("test-factor-secret", json);
            Assert.DoesNotContain("test-recovery-hash", json);
            Assert.DoesNotContain("unchanged-test-hash", json);
            Assert.DoesNotContain("old-generation", json);
        }
        Assert.Equal(42, profile.GroupId);
        Assert.True(profile.EnableEmailMfa && profile.EnablePhoneMfa && profile.EnableTotpMfa);
    }

    [Theory]
    [InlineData("pbkdf2-sha256")]
    [InlineData("pbkdf2-sha512")]
    [InlineData("pbkdf2-sha1")]
    public void Each_password_gets_a_fresh_salt_and_verifies_with_its_stored_method(string method)
    {
        const string password = "Test-密码-42";
        var policy = PasswordPolicy.DefaultSettings() with { HashMethod = method };
        var row = AccountImportRow.Parse(new Dictionary<string, string?>
        {
            ["Id"] = "alice", ["Name"] = "Alice", ["Password"] = password,
        });
        var user = row.Create(42, policy);
        var other = row.Create(42, policy);
        Assert.Equal(method, user.PasswordHashMethod);
        Assert.Equal(16, Convert.FromBase64String(user.PasswordSalt!).Length);
        Assert.NotEqual(other.PasswordSalt, user.PasswordSalt);
        Assert.NotEqual(other.Password, user.Password);
        Assert.True(user.VerifyPassword(password));
        Assert.False(user.VerifyPassword("Wrong-password-42"));
        user.PasswordSalt = other.PasswordSalt;
        Assert.False(user.VerifyPassword(password));
    }

    [Fact]
    public void Moving_preserves_the_verifier_until_a_reset_applies_the_destination_policy()
    {
        const string original = "First-password-42";
        var admin = Caller("operator", "admin");
        var user = AccountSecurity.Create(new() { Id = "alice", Name = "Alice", Password = original, GroupId = 42 },
            PasswordPolicy.DefaultSettings() with { HashMethod = "pbkdf2-sha256" });
        var salt = user.PasswordSalt;
        Assert.True(AccountSecurity.ApplyUpdate(user, new() { Id = user.Id, Name = user.Name, GroupId = 43 }, admin));
        Assert.Equal(salt, user.PasswordSalt);
        Assert.True(user.VerifyPassword(original));
        Assert.Throws<ValidationException>(() => AccountSecurity.HashPassword(original, currentUser: user));

        var reset = AccountImportRow.Parse(new Dictionary<string, string?>
        {
            ["Id"] = user.Id, ["Password"] = "Second-password-42",
        });
        Assert.True(reset.ApplyTo(user, null, admin));
        Assert.Equal("bcrypt", user.PasswordHashMethod);
        Assert.Null(user.PasswordSalt);
        Assert.True(user.VerifyPassword("Second-password-42"));
    }

    [Fact]
    public void Invalid_methods_or_malformed_salts_never_fall_back_to_bcrypt()
    {
        const string password = "First-password-42";
        var user = new User { Password = BCrypt.Net.BCrypt.HashPassword(password, 4), PasswordHashMethod = "unknown" };
        Assert.False(user.VerifyPassword(password));
        Assert.Throws<ValidationException>(() => AccountSecurity.HashPassword(password,
            PasswordPolicy.DefaultSettings() with { HashMethod = "unknown" }));
        user.PasswordHashMethod = "pbkdf2-sha256";
        Assert.False(user.VerifyPassword(password));
        user.PasswordSalt = "invalid";
        Assert.False(user.VerifyPassword(password));
        user.PasswordSalt = Convert.ToBase64String(new byte[16]);
        Assert.False(user.VerifyPassword(password));
    }

    [Fact]
    public void Import_new_user_defaults_to_bcrypt()
    {
        var row = AccountImportRow.Parse(new Dictionary<string, string?>
        {
            ["Id"] = "new-account", ["Name"] = "New account", ["Password"] = "Test-only-password-42",
        });
        var user = row.Create(null);
        Assert.Equal("bcrypt", user.PasswordHashMethod);
        Assert.Null(user.PasswordSalt);
        Assert.NotEqual("Test-only-password-42", user.Password);
        Assert.True(BCrypt.Net.BCrypt.Verify("Test-only-password-42", user.Password));
        Assert.True(user.PasswordIsInitial);
        Assert.NotEmpty(user.SecurityStamp);
        Assert.False(user.EmailVerified || user.PhoneVerified || user.EnableEmailMfa || user.EnablePhoneMfa || user.EnableTotpMfa);
    }

    [Fact]
    public void Import_existing_user_preserves_all_omitted_or_empty_security_fields()
    {
        var row = AccountImportRow.Parse(new Dictionary<string, string?>
        {
            ["Id"] = "alice", ["Name"] = "Imported rename", ["Password"] = "", ["Roles"] = " ", ["IsAdmin"] = null,
        });
        var user = Account();
        user.IsAdmin = true;
        user.IsForbidden = true;
        user.PasswordIsInitial = true;
        Assert.False(row.ApplyTo(user, null, Caller("operator", "admin")));
        Assert.Equal("Imported rename", user.Name);
        Assert.Equal("old-generation", user.SecurityStamp);
        Assert.Equal("unchanged-test-hash", user.Password);
        Assert.True(user.PasswordIsInitial);
        Assert.Equal(new[] { "reports" }, user.Roles);
        Assert.Equal(42, user.GroupId);
        Assert.True(user.IsAdmin && user.IsForbidden && user.EmailVerified && user.PhoneVerified);
        Assert.True(user.EnableEmailMfa && user.EnablePhoneMfa && user.EnableTotpMfa);
        Assert.Equal("test-factor-secret", user.TotpSecret);
        Assert.Equal("test-recovery-hash", user.RecoveryCode);
    }

    [Fact]
    public void Import_password_update_hashes_and_revokes_generation_without_resetting_other_security_fields()
    {
        var row = AccountImportRow.Parse(new Dictionary<string, string?> { ["Id"] = "alice", ["Password"] = "Replacement-test-password-42" });
        var user = Account();
        Assert.True(row.ApplyTo(user, null, Caller("operator", "admin")));
        Assert.True(BCrypt.Net.BCrypt.Verify("Replacement-test-password-42", user.Password));
        Assert.True(user.PasswordIsInitial);
        Assert.NotEqual("old-generation", user.SecurityStamp);
        Assert.Equal("Alice", user.Name);
        Assert.Equal(42, user.GroupId);
        Assert.True(user.EnableEmailMfa && user.EnablePhoneMfa && user.EnableTotpMfa);
        Assert.Equal("test-recovery-hash", user.RecoveryCode);
    }

    [Fact]
    public void Import_rejects_passwords_below_the_target_groups_minimum_before_mutating_the_account()
    {
        var row = AccountImportRow.Parse(new Dictionary<string, string?>
        {
            ["Id"] = "alice", ["Name"] = "Imported rename", ["Password"] = "Strong-Pass-42",
        });
        var user = Account();
        Assert.Throws<ValidationException>(() => row.Create(42, policy: PasswordPolicy.DefaultSettings(20)));
        Assert.Throws<ValidationException>(() => row.ApplyTo(user, 42, Caller("operator", "admin"), policy: PasswordPolicy.DefaultSettings(20)));
        Assert.Equal("Alice", user.Name);
        Assert.Equal("unchanged-test-hash", user.Password);
        Assert.Equal("old-generation", user.SecurityStamp);
        Assert.False(user.PasswordIsInitial);
    }

    [Theory]
    [InlineData("T", true)]
    [InlineData("true", true)]
    [InlineData("1", true)]
    [InlineData("F", false)]
    [InlineData("false", false)]
    [InlineData("0", false)]
    public void Import_boolean_values_are_explicit_and_allow_real_demotion(string value, bool expected)
    {
        var row = AccountImportRow.Parse(new Dictionary<string, string?> { ["Id"] = "alice", ["IsAdmin"] = value });
        var user = Account();
        user.IsAdmin = !expected;
        Assert.True(row.ApplyTo(user, null, Caller("operator", "admin")));
        Assert.Equal(expected, user.IsAdmin);
        Assert.NotEqual("old-generation", user.SecurityStamp);
    }

    [Fact]
    public void Import_explicit_group_assignment_is_different_from_missing_group_field()
    {
        var row = AccountImportRow.Parse(new Dictionary<string, string?> { ["Id"] = "alice" });
        var user = Account();
        Assert.False(row.ApplyTo(user, null, Caller("operator", "admin")));
        Assert.Equal(42, user.GroupId);
        Assert.True(row.ApplyTo(user, null, Caller("operator", "admin"), groupIdProvided: true));
        Assert.Null(user.GroupId);
        Assert.NotEqual("old-generation", user.SecurityStamp);
    }

    [Theory]
    [InlineData("SecurityStamp")]
    [InlineData("PasswordHash")]
    [InlineData("PasswordHashMethod")]
    [InlineData("PasswordSalt")]
    [InlineData("PasswordIsInitial")]
    [InlineData("TotpSecret")]
    [InlineData("RecoveryCode")]
    [InlineData("EnableTotpMfa")]
    [InlineData("EmailVerified")]
    [InlineData("Group")]
    [InlineData("GroupId")]
    [InlineData("Avatar")]
    public void Import_cannot_bind_entity_security_or_navigation_properties(string column)
    {
        Assert.Throws<ValidationException>(() => AccountImportRow.Parse(new Dictionary<string, string?>
        {
            ["Id"] = "alice", [column] = "attacker-controlled",
        }));
    }

    [Fact]
    public void Import_invalid_boolean_is_rejected_not_silently_interpreted_as_false()
    {
        Assert.Throws<ValidationException>(() => AccountImportRow.Parse(new Dictionary<string, string?>
        {
            ["Id"] = "alice", ["IsAdmin"] = "typo",
        }));
    }

    [Fact]
    public void Import_new_user_cannot_omit_password()
    {
        var row = AccountImportRow.Parse(new Dictionary<string, string?> { ["Id"] = "alice", ["Name"] = "Alice" });
        Assert.Throws<ValidationException>(() => row.Create(null));
    }

    [Fact]
    public void Hash_looking_password_input_is_still_plaintext_not_an_importable_hash()
    {
        var existingHash = BCrypt.Net.BCrypt.HashPassword("original-test-password");
        var user = Account();
        AccountSecurity.HashPassword(existingHash).ApplyTo(user);
        var importedHash = user.Password;
        Assert.NotEqual(existingHash, importedHash);
        Assert.True(BCrypt.Net.BCrypt.Verify(existingHash, importedHash));
        Assert.False(BCrypt.Net.BCrypt.Verify("original-test-password", importedHash));
    }

    [Fact]
    public void Blank_or_over_72_utf8_byte_passwords_are_rejected_before_bcrypt_truncation()
    {
        Assert.Throws<ValidationException>(() => AccountSecurity.HashPassword(" "));
        Assert.Throws<ValidationException>(() => AccountSecurity.HashPassword(new string('a', 73)));
        Assert.Throws<ValidationException>(() => AccountSecurity.HashPassword(new string('密', 25)));
    }

    [Fact]
    public void Blank_optional_contacts_remain_compatible_with_existing_forms()
    {
        var request = new CreateUserRequest { Id = "alice", Name = "Alice", Password = "Test-password-42", Email = "", Phone = " " };
        Assert.Null(request.Email);
        Assert.Null(request.Phone);
        Assert.True(Validator.TryValidateObject(request, new ValidationContext(request), [], validateAllProperties: true));
    }
}
