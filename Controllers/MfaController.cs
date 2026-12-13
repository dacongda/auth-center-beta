using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.Utils;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using OtpNet;
using StackExchange.Redis;
using System.Security.Cryptography;
using System.Text.Json;

namespace AuthCenter.Controllers;

[Route("api/[controller]")]
[ApiController]
[Authorize(Roles = "admin,user")]
public class MfaController(IDistributedCache cache, AuthCenterDbContext db, IDatabase redis,
    IVerificationCodeService codes, VerificationDeliveryService delivery) : Controller
{
    public sealed record SetupState(string UserId, string SecurityStamp, string Type, string Secret,
        string CodeId, string Destination, int ApplicationId, string VerifyTicketId);
    public sealed class PreferredMfaRequest
    {
        public string PreferredMfa { get; set; } = "";
        public string PreferedMfa { get; set; } = "";
    }

    private static CachedUser? ReadTicket(string? json)
    {
        try { return string.IsNullOrEmpty(json) ? null : JsonSerializer.Deserialize<CachedUser>(json); }
        catch (JsonException) { return null; }
    }

    [HttpPost("enableMfaSetup", Name = "EnableMfaSetup")]
    public async Task<JSONResult> EnableMfaSetup(WebAuthnRequest<string> request)
    {
        var user = HttpContext.Items["user"] as User;
        var ticket = ReadTicket(await cache.GetStringAsync($"Auth:Verify:MFA:{request.CacheOptionId}"));
        if (!MfaPolicy.IsCurrent(ticket, user) || ticket!.SessionId != HttpContext.Session.Id)
            return JSONResult.ResponseError("认证失效，请重新验证身份");
        var type = request.RequestValue == "TOTP" ? "TOTP" : VerificationCodeService.NormalizeType(request.RequestValue);
        if (type.Length == 0) return JSONResult.ResponseError("不可用的MFA类型");
        var id = Guid.NewGuid().ToString("N");
        var destination = type == "Email" ? user!.Email ?? "" : type == "SMS" ? user!.Phone ?? "" : "";
        var secret = type == "TOTP" ? Base32Encoding.ToString(KeyGeneration.GenerateRandomKey()) : "";
        var codeId = "";
        if (type != "TOTP")
        {
            if (string.IsNullOrWhiteSpace(destination)) return JSONResult.ResponseError("请先绑定有效联系方式");
            var app = await db.Application.FindAsync(user!.LoginApplication);
            var item = app?.ProviderItems.FirstOrDefault(p => VerificationCodeService.NormalizeType(p.Type ?? "") == type);
            var provider = item is null ? null : await db.Provider.FindAsync(item.ProviderId);
            if (provider is null) return JSONResult.ResponseError("无相应提供商");
            var result = await delivery.SendAsync(provider, new(HttpContext.Session.Id, type, destination, "EnableMfa", user.Id, app!.Id, user.SecurityStamp, id), HttpContext.RequestAborted);
            if (!result.Success) return JSONResult.ResponseError(result.Error);
            codeId = result.Id;
        }
        var state = new SetupState(user!.Id, user.SecurityStamp, type, secret, codeId, destination, user.LoginApplication, request.CacheOptionId);
        await cache.SetStringAsync($"mfa:enable:{HttpContext.Session.Id}:{id}", JsonSerializer.Serialize(state),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(5) });
        if (type == "TOTP")
        {
            var uri = new OtpUri(OtpType.Totp, Base32Encoding.ToBytes(secret), user.Id, issuer: "AuthCenter");
            return JSONResult.ResponseOk(new { totpUri = uri.ToUri(), secret, mfaEnableId = id });
        }
        return JSONResult.ResponseOk(new { mfaEnableId = id });
    }

    [HttpPost("enableMfaVerify", Name = "EnableMfaVerify")]
    public async Task<JSONResult> EnableMfaVerify(WebAuthnRequest<string> request)
    {
        var user = HttpContext.Items["user"] as User;
        var key = $"mfa:enable:{HttpContext.Session.Id}:{request.CacheOptionId}";
        var json = await cache.GetStringAsync(key);
        SetupState? state;
        try { state = string.IsNullOrEmpty(json) ? null : JsonSerializer.Deserialize<SetupState>(json); }
        catch (JsonException) { state = null; }
        if (user is null || user.IsForbidden || state is null || state.UserId != user.Id || state.SecurityStamp != user.SecurityStamp
            || state.Type != request.AuthType) return JSONResult.ResponseError("认证失效");
        var valid = false;
        if (state.Type == "TOTP")
        {
            var attempts = (long)await redis.ScriptEvaluateAsync(
                "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],300) end; return n",
                [$"HuiPass:MfaSetupAttempts:{HttpContext.Session.Id}:{request.CacheOptionId}"]);
            if (attempts <= 5)
            {
                try { valid = new Totp(Base32Encoding.ToBytes(state.Secret)).VerifyTotp(request.RequestValue, out _, VerificationWindow.RfcSpecifiedNetworkDelay); }
                catch (ArgumentException) { valid = false; }
            }
            else await cache.RemoveAsync(key);
        }
        else
            valid = await codes.VerifyAsync(state.CodeId,
                new(HttpContext.Session.Id, state.Type, state.Destination, "EnableMfa", user.Id, state.ApplicationId, user.SecurityStamp, request.CacheOptionId), request.RequestValue);
        if (!valid) return JSONResult.ResponseError("验证码错误或已失效");
        if (!await AtomicCache.RemoveStringIfEqualsAsync(redis, key, json!)) return JSONResult.ResponseError("认证请求已使用");

        var recoveryCode = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var recoveryHash = BCrypt.Net.BCrypt.HashPassword(recoveryCode);
        var nextStamp = Guid.NewGuid().ToString("N");
        await using var transaction = await db.Database.BeginTransactionAsync();
        var affected = await db.User.Where(MfaWriteRules.CurrentAccount(user.Id, user.SecurityStamp)).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.TotpSecret, state.Type == "TOTP" ? state.Secret : user.TotpSecret)
            .SetProperty(u => u.EnableTotpMfa, user.EnableTotpMfa || state.Type == "TOTP")
            .SetProperty(u => u.EnableEmailMfa, user.EnableEmailMfa || state.Type == "Email")
            .SetProperty(u => u.EnablePhoneMfa, user.EnablePhoneMfa || state.Type == "SMS")
            .SetProperty(u => u.EmailVerified, user.EmailVerified || state.Type == "Email")
            .SetProperty(u => u.PhoneVerified, user.PhoneVerified || state.Type == "SMS")
            .SetProperty(u => u.PreferredMfaType, state.Type)
            .SetProperty(u => u.RecoveryCode, recoveryHash)
            .SetProperty(u => u.SecurityStamp, nextStamp));
        if (affected != 1) return JSONResult.ResponseError("用户状态已变化，请重新登录");
        await db.UserSessions.Where(s => s.UserId == user.Id).ExecuteDeleteAsync();
        await transaction.CommitAsync();
        await cache.RemoveAsync($"Auth:Verify:MFA:{state.VerifyTicketId}");
        return JSONResult.ResponseOk(new { recoveryCode, requireReLogin = true }, "MFA已启用，请保存新的恢复代码并重新登录；旧恢复代码已失效");
    }

    [HttpPost("setPreferredMfa", Name = "SetPreferredMfa")]
    public async Task<JSONResult> SetPreferredMfa(PreferredMfaRequest request)
    {
        var user = HttpContext.Items["user"] as User;
        var preferred = request.PreferredMfa.Length > 0 ? request.PreferredMfa : request.PreferedMfa;
        if (user is null || preferred == "RecoveryCode" || !MfaPolicy.AllowedFactors(user, "").Contains(preferred))
            return JSONResult.ResponseError("错误的MFA类型或未启用此MFA");
        var affected = await db.User.Where(MfaWriteRules.CurrentAccount(user.Id, user.SecurityStamp))
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.PreferredMfaType, preferred));
        return affected == 1 ? JSONResult.ResponseOk() : JSONResult.ResponseError("用户状态已变化，请重新登录");
    }

    [HttpPost("disableMfaVerify", Name = "DisableMfaVerify")]
    public async Task<JSONResult> DisableMfaVerify(WebAuthnRequest<string> request)
    {
        var user = HttpContext.Items["user"] as User;
        var key = $"Auth:Verify:MFA:{request.CacheOptionId}";
        var json = await cache.GetStringAsync(key);
        var ticket = ReadTicket(json);
        if (!MfaPolicy.IsCurrent(ticket, user) || ticket!.SessionId != HttpContext.Session.Id)
            return JSONResult.ResponseError("认证失效");
        if (request.AuthType is not ("TOTP" or "Email" or "SMS")) return JSONResult.ResponseError("不可用的类型");
        if (!await AtomicCache.RemoveStringIfEqualsAsync(redis, key, json!)) return JSONResult.ResponseError("认证请求已使用");
        var type = request.AuthType;
        var nextStamp = Guid.NewGuid().ToString("N");
        await using var transaction = await db.Database.BeginTransactionAsync();
        // Every RHS reads the current row. A recovery code consumed after authentication stays consumed.
        var affected = await db.User.Where(MfaWriteRules.CurrentAccount(user!.Id, user.SecurityStamp)).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.TotpSecret, u => u.EnableTotpMfa && type != "TOTP" ? u.TotpSecret : "")
            .SetProperty(u => u.EnableTotpMfa, u => u.EnableTotpMfa && type != "TOTP")
            .SetProperty(u => u.EnableEmailMfa, u => u.EnableEmailMfa && type != "Email")
            .SetProperty(u => u.EnablePhoneMfa, u => u.EnablePhoneMfa && type != "SMS")
            .SetProperty(u => u.RecoveryCode, MfaWriteRules.RecoveryCodeAfterDisable(type))
            .SetProperty(u => u.PreferredMfaType, u => u.EnableTotpMfa && type != "TOTP" ? "TOTP"
                : u.EnableEmailMfa && type != "Email" ? "Email" : u.EnablePhoneMfa && type != "SMS" ? "SMS" : "")
            .SetProperty(u => u.SecurityStamp, nextStamp));
        if (affected != 1) return JSONResult.ResponseError("用户状态已变化");
        await db.UserSessions.Where(s => s.UserId == user.Id).ExecuteDeleteAsync();
        await transaction.CommitAsync();
        return JSONResult.ResponseOk(new { requireReLogin = true }, "MFA设置已修改，请重新登录");
    }
}
