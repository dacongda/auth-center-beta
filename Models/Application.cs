using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using System.Data;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AuthCenter.Models
{
    public class ProviderItem
    {
        [JsonIgnore]
        public int FakeId { get; set; } = 1;
        public int ProviderId { get; set; }
        public string? Type { get; set; }
        public string[] Rule { get; set; } = [];
    }

    public class SamlAttribute
    {
        [JsonIgnore]
        public int FakeId { get; set; } = 1;
        public string Name { get; set; } = String.Empty;
        public string NameFormat { get; set; } = String.Empty;
        public string Value { get; set; } = String.Empty;
    }

    public class SamlRedirect
    {
        [JsonIgnore]
        public int FakeId { get; set; } = 1;
        public string Issuer { get; set; } = String.Empty;
        public string RedirectUrl { get; set; } = String.Empty;
    }

    public class ApplicationTheme
    {
        public string PrimaryColor { get; set; } = "hsl(212, 100%, 45%)";
        public string Radius { get; set; } = "0.5";
    }

    public class LoginMethod(string name, string rule)
    {
        [JsonIgnore]
        public int FakeId { get; set; } = 1;
        public string Name { get; set; } = name; 
        public string Rule { get; set; } = rule;
    }

    public class GroupRoleRule
    {
        public int GroupId { get; set; }
        // An explicit empty selection denies everyone; omitting the entire rule restores inheritance.
        [JsonRequired]
        public string[] Roles { get; set; } = [];
    }

    public class LoginFormSettingItem
    {
        public string? Style { get; set; } = "";
        public string? Rule { get; set; } = "";
        public bool? Visible { get; set; } = true;
    }

    public class LoginFormSetting : IValidatableObject
    {
        // Stored inside the existing login_form_setting JSON document. Legacy applications omit this field.
        public string? AppearanceJson { get; set; }
        public LoginFormSettingItem? LoginPanel { get; set; } = default!;
        public LoginFormSettingItem? LoginBackground { get; set; } = default!;
        public LoginFormSettingItem? FormLogo { get; set; } = default!;
        public LoginFormSettingItem? Input { get; set; } = default!;
        public LoginFormSettingItem? LoginButton { get; set; } = default!;
        public LoginFormSettingItem? ThirdPartLogin { get; set; } = default!;

        public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
        {
            if (string.IsNullOrEmpty(AppearanceJson)) yield break;
            if (AppearanceJson.Length > 65_536 || !IsValidAppearance(AppearanceJson))
                yield return new ValidationResult("登录页外观配置必须是有效的 v1 JSON 对象，且不能超过 65536 个字符", [nameof(AppearanceJson)]);
        }

        private static bool IsValidAppearance(string value)
        {
            try
            {
                using var document = JsonDocument.Parse(value, new JsonDocumentOptions { MaxDepth = 12 });
                var root = document.RootElement;
                return root.ValueKind == JsonValueKind.Object && root.TryGetProperty("version", out var version)
                    && version.ValueKind == JsonValueKind.Number && version.TryGetInt32(out var number) && number == 1
                    && HasSafeKeys(root);
            }
            catch (JsonException) { return false; }
        }

        private static bool HasSafeKeys(JsonElement element) => element.ValueKind switch
        {
            JsonValueKind.Object => element.EnumerateObject().All(property =>
                property.Name is not ("__proto__" or "constructor" or "prototype") && HasSafeKeys(property.Value)),
            JsonValueKind.Array => element.EnumerateArray().All(HasSafeKeys),
            _ => true
        };
    }

    [Index(nameof(ClientId), IsUnique = true)]
    public class Application : BaseModel
    {
        [Required]
        public string? Name { get; set; }
        public string? DisplayName { get; set; }
        public string? FaviconUrl { get; set; }
        public string? LogoUrl { get; set; }
        public string? LogoDarkUrl { get; set; }
        public bool EnableAuthorizeConfirm { get; set; } = false;
        public int FailLoginLimit { get; set; } = 5;
        public int FailLoginForzenMinute { get; set; } = 15;
        [Required]
        public string? ClientId { get; set; }
        [Required]
        public string? ClientSecret { get; set; }
        [Required]
        public string[]? Scopes { get; set; }
        [Required]
        public int CertId { get; set; }
        public int[] GroupIds { get; set; } = [];
        // Virtual grants never authorize physical group resources, even though both share group IDs.
        internal bool VirtualGroupIdsProvided { get; private set; }
        public int[] VirtualGroupIds
        {
            get;
            set { field = value; VirtualGroupIdsProvided = true; }
        } = [];
        // Omission on PUT preserves existing restrictions; an explicit [] clears them.
        public List<GroupRoleRule>? GroupRoleRules { get; set; }
        public string[]? RedirectUrls { get; set; }
        public int ExpiredSecond { get; set; }
        public int AccessExpiredSecond { get; set; }
        public string[] SamlAudiences { get; set; } = [];
        public List<SamlRedirect> SamlRedirects { get; set; } = [];
        public List<SamlAttribute> SamlAttributes { get; set; } = [];
        public bool SamlResponseCompress { get; set; }
        public bool SamlEncrypt { get; set; }
        public List<LoginMethod> LoginMethods { get; set; } = [];
        public LoginFormSetting LoginFormSetting { get; set; } = default!;
        public List<ProviderItem> ProviderItems { get; set; } = [];
        // Admin-only binding commands, never part of the public login provider list.
        [NotMapped] public int? PaymentVersion { get; set; }
        public ApplicationTheme Theme { get; set; } = new ApplicationTheme();
        public Cert? Cert { get; set; }
        [NotMapped]
        public List<Provider> Providers { get; set; } = [];

        public object GetMaskedApplicationObj()
        {
            return new
            {
                Id,
                Name,
                DisplayName,
                ClientId,
                FaviconUrl,
                EnableAuthorizeConfirm,
                LogoUrl,
                LogoDarkUrl,
                Scopes,
                LoginMethods,
                LoginFormSetting,
                ProviderItems,
                Providers,
                Theme
            };
        }

        public Application GetMaskedApplication()
        {
            return new Application
            {
                Id = Id,
                Name = Name,
                DisplayName = DisplayName,
                ClientId = ClientId,
                FaviconUrl = FaviconUrl,
                EnableAuthorizeConfirm = EnableAuthorizeConfirm,
                LogoUrl = LogoUrl,
                LogoDarkUrl = LogoDarkUrl,
                Scopes = Scopes,
                LoginMethods = LoginMethods,
                LoginFormSetting = LoginFormSetting,
                ProviderItems = ProviderItems,
                Providers = Providers,
                Theme = Theme
            };
        }
    }
}
