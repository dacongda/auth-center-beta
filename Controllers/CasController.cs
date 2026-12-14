using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.Utils;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using AuthCenter.ViewModels.Response;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using StackExchange.Redis;
using System.Text.Json;
using System.Web;

namespace AuthCenter.Controllers;

[Route("[controller]")]
public class CasController(AuthCenterDbContext authCenterDbContext, IDistributedCache cache,
    IConfiguration configuration, IDatabase database) : Controller
{
    private readonly IDistributedCache _cache = cache;
    private readonly AuthCenterDbContext _authCenterDbContext = authCenterDbContext;
    private readonly IConfiguration _configuration = configuration;
    private string RequestUrl => ControllerUtils.GetFrontUrl(_configuration, Request);
    private string ResponseFormat => Request.Query["format"] == "json" ? "json" : "xml";

    [HttpGet("{groupName}/{clientId}/validate", Name = "CAS validate")]
    public async Task<string> CasValidate(string groupName, string clientId)
    {
        var ticketId = Request.Query["ticket"].ToString();
        var service = Request.Query["service"].ToString();
        var ticket = await ConsumeTicketAsync(ticketId, false);
        if (ticket is null || !CasTicketRules.ValidateBinding(ticket, ticketId, clientId, groupName, service)
            || await GetApplicationAsync(clientId, service) is not { } application || await GetTicketUserAsync(ticket, application) is null)
            return "no\n";
        return $"yes\n{ticket.CasToken.AuthenticationSuccess!.User}\n";
    }

    [HttpGet("{groupName}/{clientId}/serviceValidate", Name = "CAS Service validate")]
    [HttpGet("{groupName}/{clientId}/proxyValidate", Name = "CAS Proxy validate")]
    [HttpGet("{groupName}/{clientId}/p3/serviceValidate", Name = "CAS P3 Service validate")]
    [HttpGet("{groupName}/{clientId}/p3/proxyValidate", Name = "CAS P3 Proxy validate")]
    public async Task<IActionResult> CasServiceValidate(string groupName, string clientId)
    {
        var ticketId = Request.Query["ticket"].ToString();
        var service = Request.Query["service"].ToString();
        var allowProxy = Request.Path.Value?.EndsWith("/proxyValidate", StringComparison.OrdinalIgnoreCase) == true;
        var ticket = await ConsumeTicketAsync(ticketId, allowProxy);
        if (ticket is null)
            return Failure("INVALID_TICKET", "Ticket not recognized");
        if (!CasTicketRules.ValidateBinding(ticket, ticketId, clientId, groupName, service))
            return Failure("INVALID_SERVICE", "Ticket is not valid for this client, group or service");

        var application = await GetApplicationAsync(clientId, service);
        if (application is null || await GetTicketUserAsync(ticket, application) is null)
            return Failure("INVALID_TICKET", "Ticket authorization is no longer valid");

        // The IOU must only be returned when the callback actually succeeded.
        ticket.CasToken.AuthenticationSuccess!.ProxyGrantingTicket = null;
        var callback = Request.Query["pgtUrl"].ToString();
        if (!string.IsNullOrEmpty(callback))
        {
            if (!Uri.TryCreate(callback, UriKind.Absolute, out var callbackUri)
                || callbackUri.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(callbackUri.UserInfo)
                || !string.IsNullOrEmpty(callbackUri.Fragment))
                return Failure("INVALID_PROXY_CALLBACK", "Callback must be an HTTPS URI");

            var pgt = $"PGT-{Guid.NewGuid():N}";
            var iou = $"PGTIOU-{Guid.NewGuid():N}";
            var storedGrant = CasTicketRules.CreateProxyGrantingTicket(ticket, pgt, callback);
            var pgtKey = $"Login:CAS:PGT:{pgt}";
            var callbackBuilder = new UriBuilder(callbackUri);
            var query = HttpUtility.ParseQueryString(callbackBuilder.Query);
            query["pgtId"] = pgt;
            query["pgtIou"] = iou;
            callbackBuilder.Query = query.ToString();
            using var handler = new HttpClientHandler { AllowAutoRedirect = false };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
            try
            {
                using var response = await client.GetAsync(callbackBuilder.Uri, HttpContext.RequestAborted);
                if (!response.IsSuccessStatusCode)
                {
                    return Failure("INVALID_PROXY_CALLBACK", "Proxy callback failed");
                }
            }
            catch (HttpRequestException)
            {
                return Failure("INVALID_PROXY_CALLBACK", "Proxy callback failed");
            }
            catch (OperationCanceledException)
            {
                return Failure("INVALID_PROXY_CALLBACK", "Proxy callback failed");
            }
            // Do not activate the grant until the callback has acknowledged it. A failed or pending
            // callback must not be able to exchange the disclosed PGT for usable proxy tickets.
            await _cache.SetStringAsync(pgtKey, JsonSerializer.Serialize(storedGrant), new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(application.AccessExpiredSecond)
            });
            ticket.CasToken.AuthenticationSuccess.ProxyGrantingTicket = iou;
        }
        return CasResult.GetResponse(ticket.CasToken, ResponseFormat);
    }

    [HttpGet("{groupName}/{clientId}/proxy", Name = "CAS proxy")]
    public async Task<IActionResult> CasProxy(string groupName, string clientId)
    {
        var pgt = Request.Query["pgt"].ToString();
        var targetService = Request.Query["targetService"].ToString();
        if (string.IsNullOrEmpty(pgt) || !pgt.StartsWith("PGT-", StringComparison.Ordinal)
            || string.IsNullOrEmpty(targetService))
            return ProxyFailure("INVALID_REQUEST", "PGT and targetService are required");

        var json = await _cache.GetStringAsync($"Login:CAS:PGT:{pgt}");
        CasProxyGrantingTicket? grant;
        try
        {
            grant = string.IsNullOrEmpty(json) ? null : JsonSerializer.Deserialize<CasProxyGrantingTicket>(json);
        }
        catch (JsonException)
        {
            return ProxyFailure("INVALID_TICKET", "Ticket not recognized");
        }
        if (grant?.CasToken?.AuthenticationSuccess is null || grant.Ticket != pgt
            || grant.ClientId != clientId || grant.GroupName != groupName
            || string.IsNullOrEmpty(grant.ProxyCallback) || string.IsNullOrEmpty(grant.SecurityStamp))
            return ProxyFailure("INVALID_TICKET", "Ticket not recognized");

        // This endpoint's client namespace only issues PTs for that client's registered services.
        var application = await GetApplicationAsync(clientId, targetService);
        var source = new CasServiceTicket(grant.Ticket, grant.ClientId, grant.GroupName, grant.Service,
            grant.SecurityStamp, grant.CasToken);
        if (application is null || await GetTicketUserAsync(source, application) is null)
            return ProxyFailure("UNAUTHORIZED_SERVICE", "Proxy grant or target service is not authorized");

        // PGT is a reusable grant until its expiry; ST and PT, unlike PGT, are single-use tickets.
        var ticket = $"PT-{Guid.NewGuid():N}";
        var proxyTicket = CasTicketRules.CreateProxyTicket(grant, ticket, targetService);
        await _cache.SetStringAsync($"Login:CAS:PT:{ticket}", JsonSerializer.Serialize(proxyTicket), new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(application.AccessExpiredSecond)
        });
        return CasResult.GetResponse(new ServiceResponse
        {
            ProxySuccess = new ServiceResponse.CasProxySuccess { ProxyTicket = ticket }
        }, ResponseFormat);
    }

    private async Task<CasServiceTicket?> ConsumeTicketAsync(string ticketId, bool allowProxy)
    {
        var key = CasTicketRules.GetValidationKey(ticketId, allowProxy);
        if (key is null) return null;
        var json = await AtomicCache.ConsumeStringAsync(database, key);
        if (string.IsNullOrEmpty(json)) return null;
        try
        {
            return ticketId.StartsWith("PT-", StringComparison.Ordinal)
                ? JsonSerializer.Deserialize<CasProxyTicket>(json)?.AsServiceTicket()
                : JsonSerializer.Deserialize<CasServiceTicket>(json);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private async Task<Application?> GetApplicationAsync(string clientId, string service)
    {
        if (string.IsNullOrEmpty(service)) return null;
        var application = await _authCenterDbContext.Application.Include(a => a.Cert)
            .AsNoTracking().FirstOrDefaultAsync(a => a.ClientId == clientId);
        return application is not null && application.AccessExpiredSecond > 0
            && RedirectUriPolicy.IsAllowed(service, application.RedirectUrls) ? application : null;
    }

    private async Task<User?> GetTicketUserAsync(CasServiceTicket ticket, Application application)
    {
        var subject = ticket.CasToken.AuthenticationSuccess?.User;
        if (string.IsNullOrEmpty(subject) || string.IsNullOrEmpty(ticket.SecurityStamp)) return null;
        var user = await _authCenterDbContext.User.Include(u => u.Group).AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == subject);
        if (user is null || !AccountSecurity.IsCurrent(user, ticket.SecurityStamp)
            || !LoginApplicationRoute.AllowsUser(application, user)) return null;
        var rootId = GroupHierarchy.RootId(user);
        if (!await _authCenterDbContext.Group.AnyAsync(g => g.Id == rootId && g.Name == ticket.GroupName && g.ParentId == 0))
            return null;
        // A reusable proxy grant can outlive changes to the group's default roles.
        user.Roles = await AccountSecurity.EffectiveRolesAsync(_authCenterDbContext, user);
        if (ticket.CasToken.AuthenticationSuccess?.CasAttributes is { } attributes)
        {
            attributes.UserAttributes = user.GetMaskedUser();
            attributes.UserAttributes.IsAdmin = ManagementScope.For(user).IsAdmin;
            attributes.MemberOf = user.Group!.ParentChain.Split('/', StringSplitOptions.RemoveEmptyEntries);
        }
        return user;
    }

    private ContentResult Failure(string code, string message) => CasResult.GetFailResponse(code, message, ResponseFormat);

    private ContentResult ProxyFailure(string code, string message) => CasResult.GetResponse(new ServiceResponse
    {
        ProxyFailure = new ServiceResponse.CasAuthenticationFailure { Code = code, Message = message }
    }, ResponseFormat);

    [HttpPost("{groupName}/{clientId}/samlValidate", Name = "CAS saml validate")]
    public async Task<IActionResult> SamlValidate(string groupName, string clientId, [FromQuery(Name = "TARGET")] string? target)
    {
        CasSamlValidateRequest? envelope;
        try
        {
            using var reader = new StreamReader(Request.Body);
            envelope = CasSamlValidateRequest.FromXml(await reader.ReadToEndAsync(HttpContext.RequestAborted));
        }
        catch (InvalidOperationException)
        {
            return Failure("INVALID_REQUEST", "Invalid CAS SAML request");
        }
        var ticketId = envelope?.Body?.CasSamlRequest?.AssertionArtiface ?? string.Empty;
        var ticket = await ConsumeTicketAsync(ticketId, false);
        if (ticket is null || !CasTicketRules.ValidateBinding(ticket, ticketId, clientId, groupName, target ?? string.Empty))
            return Failure("INVALID_TICKET", "Ticket not recognized for this target");
        var application = await GetApplicationAsync(clientId, target ?? string.Empty);
        if (application?.Cert is null || await GetTicketUserAsync(ticket, application) is not { } user)
            return Failure("INVALID_TICKET", "Ticket authorization is no longer valid");

        var samlResponse = SamlUtil.GetRawSAMLResponse(user, application, RequestUrl, RequestUrl,
            target!, ticketId, Guid.NewGuid().ToString("N"), false, envelope!.Body.CasSamlRequest.RequestID);
        return CasResult.GetResponse(new CasEnvlopeResponse
        {
            Body = new CasEnvlopeResponse.CasSamlInnerResponse { Response = samlResponse.DocumentElement! }
        }, "xml");
    }
}
