using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;

namespace AuthCenter.Models;

// The latest revision is the setting. One insert records both the decision and its audit trail.
[PrimaryKey(nameof(Key), nameof(Version))]
[Index(nameof(ActorId), nameof(TotpStep), IsUnique = true)]
public sealed class FeatureChange
{
    public required string Key { get; init; }
    public int Version { get; init; }
    public bool Enabled { get; init; }
    public required string ActorId { get; init; }
    public long TotpStep { get; init; }
    [MaxLength(200)] public required string Reason { get; init; }
    public DateTime ChangedAt { get; init; } = DateTime.UtcNow;
}
