using System.ComponentModel.DataAnnotations;

namespace AuthCenter.ViewModels.Request;

// These are deliberately not User entities: credentials, MFA settings and stamps are never bindable.
public sealed class CreateUserRequest
{
    [Required]
    public string Id { get; set; } = "";
    [Required]
    public string Name { get; set; } = "";
    [Required]
    public string Password { get; set; } = "";
    [EmailAddress]
    public string? Email
    {
        get => field;
        set => field = string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
    [Phone]
    public string? Phone
    {
        get => field;
        set => field = string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
    public string[] Roles { get; set; } = [];
    public bool IsAdmin { get; set; }
    public bool IsForbidden { get; set; }
    public int? GroupId { get; set; }
}

public sealed class UnbindThirdPartyRequest
{
    [Required]
    public string UserId { get; set; } = "";
    [Required]
    public string ProviderName { get; set; } = "";
}

public sealed class UpdateUserRequest
{
    public string? NewPassword { get; set; }
    [Required]
    public string Id { get; set; } = "";
    [Required]
    public string Name { get; set; } = "";

    // Nullable scalars/flags retain the difference between an omitted field and an explicit demotion/clear.
    public string[]? Roles { get; set; }
    public bool? IsAdmin { get; set; }
    public bool? IsForbidden { get; set; }

    [EmailAddress]
    public string? Email
    {
        get => field;
        set { field = string.IsNullOrWhiteSpace(value) ? null : value.Trim(); EmailProvided = true; }
    }
    [Phone]
    public string? Phone
    {
        get => field;
        set { field = string.IsNullOrWhiteSpace(value) ? null : value.Trim(); PhoneProvided = true; }
    }
    public int? GroupId
    {
        get => field;
        set { field = value; GroupIdProvided = true; }
    }

    [System.Text.Json.Serialization.JsonIgnore, Newtonsoft.Json.JsonIgnore]
    public bool EmailProvided { get; private set; }
    [System.Text.Json.Serialization.JsonIgnore, Newtonsoft.Json.JsonIgnore]
    public bool PhoneProvided { get; private set; }
    [System.Text.Json.Serialization.JsonIgnore, Newtonsoft.Json.JsonIgnore]
    public bool GroupIdProvided { get; private set; }
}
