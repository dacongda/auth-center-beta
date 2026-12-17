using System.ComponentModel.DataAnnotations;

namespace AuthCenter.ViewModels.Request;

public sealed class ChangeInitialPasswordRequest
{
    [Required, StringLength(32, MinimumLength = 32)]
    public string PasswordChangeId { get; set; } = "";
    [Required]
    public string NewPassword { get; set; } = "";
}
