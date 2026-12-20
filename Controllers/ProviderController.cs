using AuthCenter.Captcha;
using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Providers.SMSProvider;
using AuthCenter.Services;
using AuthCenter.Utils;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;

namespace AuthCenter.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    [Authorize(Policy = ManagementScope.PlatformPolicy)]
    public class ProviderController(AuthCenterDbContext authCenterDbContext) : Controller
    {
        private readonly AuthCenterDbContext _authCenterDbContext = authCenterDbContext;
        private IQueryable<Provider> VisibleProviders => _authCenterDbContext.Provider.Where(p => p.Type != "Payment");

        [HttpGet("list", Name = "GetProviderList")]
        public JSONResult List(int? page, int? pageSize)
        {
            var visible = VisibleProviders;
            if (page is not null && pageSize is not null)
            {
                var providerPageList = visible
                    .Select(p => new { p.Id, p.Name, p.DisplayName, p.FaviconUrl, p.Type, p.SubType })
                    .OrderBy(e => e.Id)
                    .Skip((int)((page - 1) * pageSize))
                    .Take((int)pageSize).ToList();
                var count = visible.Count();
                return JSONResult.ResponseList(providerPageList, count);
            }

            var providerList = visible.Select(p => new { p.Id, p.Name, p.DisplayName, p.FaviconUrl, p.Type, p.SubType }).ToList();
            return JSONResult.ResponseOk(providerList);
        }

        [HttpGet(Name = "GetProvider")]
        public JSONResult Get(int id)
        {
            var provider = VisibleProviders.AsNoTracking().Where(p => p.Id == id)
                .Select(p => new
                {
                    p.Id, p.CreatedAt, p.UpdatedAt, p.Name, p.DisplayName, p.Type, p.SubType, p.FaviconUrl,
                    p.ClientId, HasClientSecret = p.ClientSecret != null && p.ClientSecret != "",
                    p.CertId, p.ConfigureUrl, p.AuthEndpoint, p.TokenEndpoint, p.UserInfoEndpoint,
                    p.JwksEndpoint, p.Scopes, p.TokenType, p.UserInfoMap, p.Subject, p.Body, p.LinkBody,
                    p.EnableSSL, p.Port, p.RegionId, p.SceneId, p.Domain
                }).SingleOrDefault();
            if (provider == null)
            {
                return JSONResult.ResponseError("无此提供商");
            }
            return JSONResult.ResponseOk(provider);
        }

        [HttpPost(Name = "AddProvider")]
        public JSONResult Add(Provider provider)
        {
            if (IsPayment(provider)) return JSONResult.ResponseError("请在支付中心管理支付提供商");
            _authCenterDbContext.Add(provider);
            var ok = _authCenterDbContext.SaveChanges();
            return JSONResult.ResponseOk();
        }

        [HttpPut(Name = "UpadteProvider")]
        public JSONResult Upadte(Provider provider)
        {

            var saved = VisibleProviders.AsNoTracking().SingleOrDefault(p => p.Id == provider.Id);
            if (saved == null) return JSONResult.ResponseError("无此提供商");
            if (IsPayment(provider)) return JSONResult.ResponseError("请在支付中心管理支付提供商");
            var keepSecret = string.IsNullOrWhiteSpace(provider.ClientSecret) &&
                saved.Type == provider.Type && saved.SubType == provider.SubType;
            if (keepSecret && !CanReuseSecret(saved, provider)) return JSONResult.ResponseError(SecretRequired);

            var entry = _authCenterDbContext.Update(provider);
            if (keepSecret) entry.Property(p => p.ClientSecret).IsModified = false;
            _authCenterDbContext.SaveChanges();

            return JSONResult.ResponseOk();
        }

        [HttpDelete(Name = "DeleteProvider")]
        public JSONResult Delete(int id)
        {
            var effected = VisibleProviders.Where(c => c.Id == id).ExecuteDelete();
            if (effected == 0)
            {
                return JSONResult.ResponseError("删除失败，请确认提供商未绑定应用");
            }

            return JSONResult.ResponseOk();
        }

        private static bool IsPayment(Provider provider) => string.Equals(provider.Type?.Trim(), PaymentModule.Key, StringComparison.OrdinalIgnoreCase);
        private const string SecretRequired = "服务连接配置已变更，请重新输入密钥";

        // 防止通过修改服务地址将已保存的密钥发送到其他服务器。
        private static bool CanReuseSecret(Provider saved, Provider draft) =>
            string.IsNullOrEmpty(saved.ClientSecret) || draft.Type switch
            {
                "Email" => saved.ConfigureUrl == draft.ConfigureUrl && saved.Port == draft.Port && saved.EnableSSL == draft.EnableSSL,
                "Auth" => saved.TokenEndpoint == draft.TokenEndpoint && saved.ConfigureUrl == draft.ConfigureUrl,
                "Storage" => saved.ConfigureUrl == draft.ConfigureUrl && saved.EnableSSL == draft.EnableSSL,
                "SMS" when draft.SubType == "Twilio" => saved.RegionId == draft.RegionId && saved.SceneId == draft.SceneId,
                _ => true
            };

        private bool ResolveTestSecret(Provider draft)
        {
            if (draft.Id <= 0 || !string.IsNullOrWhiteSpace(draft.ClientSecret)) return true;
            var saved = _authCenterDbContext.Provider.AsNoTracking().SingleOrDefault(p => p.Id == draft.Id);
            if (saved == null || saved.Type != draft.Type || saved.SubType != draft.SubType || !CanReuseSecret(saved, draft))
                return false;
            draft.ClientSecret = saved.ClientSecret;
            return true;
        }

        public sealed record CaptchaTestRequest(Provider Provider, string CaptchaId, string Code);

        [HttpPost("testCaptcha", Name = "TestCaptchaProvider")]
        public JSONResult TestCaptcha(CaptchaTestRequest request, [FromServices] IDistributedCache cache)
        {
            var provider = request.Provider;
            if (provider.Type != "Captcha" || provider.SubType is not ("Aliyun" or "Cloudflare" or "HCaptcha" or "ReCaptchaV2" or "TencentTsec") ||
                string.IsNullOrWhiteSpace(provider.ClientId) || !ResolveTestSecret(provider) || string.IsNullOrWhiteSpace(provider.ClientSecret) ||
                string.IsNullOrWhiteSpace(request.CaptchaId) || string.IsNullOrWhiteSpace(request.Code))
            {
                return JSONResult.ResponseError("外部验证码配置或验证参数无效");
            }

            try
            {
                var captcha = ICaptchaProvider.GetCaptchaProvider(provider, cache);
                return captcha.VerifyCode(request.CaptchaId, request.Code, HttpContext.Connection.RemoteIpAddress?.ToString() ?? "")
                    ? JSONResult.ResponseOk()
                    : JSONResult.ResponseError("验证码验证失败，请检查提供商配置后重试");
            }
            catch (Exception)
            {
                // 第三方异常可能包含密钥或票据，不回传原始内容。
                return JSONResult.ResponseError("验证码服务调用失败，请检查配置和网络连接");
            }
        }

        [HttpPost("testSendEmail", Name = "TestEmailProvider")]
        public async Task<JSONResult> TestSendEmail(ProviderViewModel provider, CancellationToken cancellationToken)
        {
            if (provider.Type != "Email" || !ResolveTestSecret(provider)) return JSONResult.ResponseError(SecretRequired);
            try
            {
                var body = provider.Body!.Replace("%code%", "123456");
                await EmailUtils.SendEmailAsync(provider.ConfigureUrl!, provider.Port!.Value, provider.EnableSSL!.Value,
                    provider.ClientId!, provider.ClientSecret!, provider.Destination!, provider.Subject!, body, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                return JSONResult.ResponseError("邮件发送失败，请检查配置和网络连接");
            }

            return JSONResult.ResponseOk();
        }

        [HttpPost("testSendSMS", Name = "TestSMSProvider")]
        public async Task<JSONResult> TestSendSMS(ProviderViewModel provider)
        {
            if (provider.Type != "SMS" || !ResolveTestSecret(provider)) return JSONResult.ResponseError(SecretRequired);
            try
            {
                var smsProvider = ISMSProvider.GetSMSProvider(provider);
                if (!await smsProvider.SendSMS(provider.Destination ?? "", ["123456"]))
                {
                    return JSONResult.ResponseError("发送失败");
                }
            }
            catch (Exception)
            {
                return JSONResult.ResponseError("短信发送失败，请检查配置和网络连接");
            }

            return JSONResult.ResponseOk();
        }
    }
}
