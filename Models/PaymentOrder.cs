using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;

namespace AuthCenter.Models;

[Index(nameof(PublicId), IsUnique = true)]
public sealed class PaymentProduct
{
    public int Id { get; set; }
    [MaxLength(64)] public required string PublicId { get; init; }
    public int ApplicationId { get; set; }
    [MaxLength(160)] public string Name { get; set; } = "";
    [MaxLength(1000)] public string Description { get; set; } = "";
    public long AmountMinor { get; set; }
    [MaxLength(3)] public string Currency { get; set; } = "CNY";
    public int[] ProviderIds { get; set; } = [];
    public bool Enabled { get; set; }
    [MaxLength(16)] public string DefaultReturnMode { get; set; } = "CENTER_RESULT";
    [MaxLength(1000)] public string DefaultReturnUrl { get; set; } = "";
    [MaxLength(1000)] public string NotifyUrl { get; set; } = "";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

public sealed class PaymentOrder
{
    [Key, MaxLength(64)] public required string OrderNo { get; init; }
    public int ApplicationId { get; init; }
    public int? ProductId { get; init; }
    [MaxLength(64)] public string? ProductPublicId { get; set; }
    [MaxLength(128)] public string? AppOrderNo { get; init; }
    [MaxLength(128)] public string? BuyerId { get; set; }
    [MaxLength(16)] public required string Mode { get; init; }
    public long AmountMinor { get; init; }
    [MaxLength(3)] public required string Currency { get; init; }
    [MaxLength(200)] public string Subject { get; set; } = "";
    [MaxLength(1000)] public string Description { get; set; } = "";
    public int? ProviderId { get; set; }
    [MaxLength(16)] public string? ProviderChannel { get; set; }
    [MaxLength(16)] public string Status { get; set; } = "PENDING";
    [MaxLength(256)] public string? ProviderReference { get; set; }
    [MaxLength(256)] public string? TransactionId { get; set; }
    public string? ProviderRedirectUrl { get; set; }
    [MaxLength(2000)] public string? ProviderQrCode { get; set; }
    public string? CheckoutToken { get; set; }
    [MaxLength(128)] public string? CheckoutTokenHash { get; set; }
    public DateTime? CheckoutTokenExpiresAt { get; set; }
    [MaxLength(16)] public string ReturnMode { get; set; } = "CENTER_RESULT";
    [MaxLength(1000)] public string ReturnUrl { get; set; } = "";
    [MaxLength(1000)] public string NotifyUrl { get; set; } = "";
    [MaxLength(256)] public string? State { get; set; }
    public string? TicketToken { get; set; }
    public DateTime? PaidAt { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

public sealed class PaymentNotification
{
    public long Id { get; set; }
    [MaxLength(64)] public required string OrderNo { get; init; }
    [MaxLength(64)] public required string EventId { get; init; }
    public int ApplicationId { get; init; }
    [MaxLength(1000)] public required string Url { get; init; }
    public string Payload { get; init; } = "";
    public int Attempts { get; set; }
    public DateTime NextAttemptAt { get; set; } = DateTime.UtcNow;
    public DateTime? DeliveredAt { get; set; }
    [MaxLength(500)] public string? LastError { get; set; }
}
