using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;

namespace AuthCenter.Models;

public sealed class PaymentBinding
{
    [Key, System.ComponentModel.DataAnnotations.Schema.DatabaseGenerated(System.ComponentModel.DataAnnotations.Schema.DatabaseGeneratedOption.None)]
    public int ProviderId { get; init; }
    public int ApplicationId { get; init; }
    public Guid CallbackId { get; init; } = Guid.NewGuid();
    public bool IsActive { get; set; } = true;
    public DateTime? DisabledAt { get; set; }
}

public sealed class PaymentTicket
{
    [Key, MaxLength(128)] public required string TicketHash { get; init; }
    [MaxLength(64)] public required string OrderNo { get; init; }
    public int ApplicationId { get; init; }
    public DateTime ExpiresAt { get; init; }
    public DateTime CreatedAt { get; init; } = DateTime.UtcNow;
}

[Index(nameof(Channel), nameof(Merchant), nameof(EventId), IsUnique = true)]
public sealed class PaymentEvent
{
    public long Id { get; init; }
    public int? ProviderId { get; init; }
    public int ApplicationId { get; init; }
    public required string Channel { get; init; }
    public required string Merchant { get; init; }
    public required string EventId { get; init; }
    public required string EventType { get; init; }
    public required string TransactionId { get; init; }
    public DateTime ReceivedAt { get; init; } = DateTime.UtcNow;
}
