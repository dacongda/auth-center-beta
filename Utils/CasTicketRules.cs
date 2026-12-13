using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Response;
using System.Text.Json;

namespace AuthCenter.Utils;

/// <summary>Shared ST/PT routing, binding and immutable proxy-chain rules.</summary>
public static class CasTicketRules
{
    public static string? GetValidationKey(string ticket, bool allowProxy)
    {
        if (string.IsNullOrEmpty(ticket) || ticket.Length > 256
            || !ticket.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) return null;
        if (ticket.StartsWith("ST-", StringComparison.Ordinal)) return $"Login:CAS:ST:{ticket}";
        if (allowProxy && ticket.StartsWith("PT-", StringComparison.Ordinal)) return $"Login:CAS:PT:{ticket}";
        return null;
    }

    public static bool ValidateBinding(CasServiceTicket ticket, string ticketId, string clientId,
        string groupName, string service) => !string.IsNullOrEmpty(ticket.SecurityStamp)
        && ticket.CasToken?.AuthenticationSuccess is not null
        && ticket.Ticket == ticketId && ticket.ClientId == clientId && ticket.GroupName == groupName
        && ticket.Service == service;

    public static CasProxyGrantingTicket CreateProxyGrantingTicket(CasServiceTicket source, string pgt, string callback)
    {
        var response = Clone(source.CasToken);
        response.AuthenticationSuccess!.ProxyGrantingTicket = null;
        return new(pgt, source.ClientId, source.GroupName, source.Service, callback, source.SecurityStamp, response);
    }

    public static CasProxyTicket CreateProxyTicket(CasProxyGrantingTicket source, string ticket, string targetService)
    {
        var response = Clone(source.CasToken);
        var success = response.AuthenticationSuccess ?? throw new InvalidOperationException("Invalid proxy grant");
        success.Proxies = [source.ProxyCallback, .. (success.Proxies ?? [])];
        success.ProxyGrantingTicket = null;
        success.Service = targetService;
        return new(ticket, source.ClientId, source.GroupName, targetService, source.SecurityStamp, response);
    }

    private static ServiceResponse Clone(ServiceResponse response) =>
        JsonSerializer.Deserialize<ServiceResponse>(JsonSerializer.Serialize(response))
        ?? throw new InvalidOperationException("Invalid CAS response");
}
