using AuthCenter.ViewModels.Response;

namespace AuthCenter.ViewModels;

public sealed record CasServiceTicket(string Ticket, string ClientId, string GroupName, string Service,
    string SecurityStamp, ServiceResponse CasToken);

public sealed record CasProxyGrantingTicket(string Ticket, string ClientId, string GroupName, string Service,
    string ProxyCallback, string SecurityStamp, ServiceResponse CasToken);

public sealed record CasProxyTicket(string Ticket, string ClientId, string GroupName, string Service,
    string SecurityStamp, ServiceResponse CasToken)
{
    public CasServiceTicket AsServiceTicket() => new(Ticket, ClientId, GroupName, Service, SecurityStamp, CasToken);
}
