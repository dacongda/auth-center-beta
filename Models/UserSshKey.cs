namespace AuthCenter.Models;

public class UserSshKey
{
    public int Id { get; set; }
    public required string UserId { get; set; }
    public string Name { get; set; } = string.Empty;
    public required string PublicKey { get; set; }
    public required string Fingerprint { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}
