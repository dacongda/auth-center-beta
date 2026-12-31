using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Models;

// Historical evidence must survive logout, account deletion and organization changes.
[Index(nameof(OccurredAt), nameof(Id))]
[Index(nameof(UserId), nameof(OccurredAt), nameof(Id))]
[Index(nameof(OrganizationId), nameof(OccurredAt), nameof(Id))]
public sealed class OperationLog
{
    public Guid Id { get; init; } = Guid.CreateVersion7();
    public DateTime OccurredAt { get; init; } = DateTime.UtcNow;
    public string? UserId { get; init; }
    public int? OrganizationId { get; init; }
    public required string Operation { get; init; }
    public string? TargetId { get; init; }
    public required string Method { get; init; }
    public string? IpAddress { get; init; }
    public required string Outcome { get; init; }
    public int StatusCode { get; init; }
    public required string TraceId { get; init; }
}
