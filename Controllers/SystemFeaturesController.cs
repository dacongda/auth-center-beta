using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using OtpNet;

namespace AuthCenter.Controllers;

[ApiController]
[Authorize(Policy = ManagementScope.PlatformPolicy)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
[Route("api/system/features")]
public sealed class SystemFeaturesController(AuthCenterDbContext db, PaymentModule module) : ControllerBase
{
    public sealed record Feature(string Key, bool Installed, bool Enabled, bool? Online, int Version, bool PasswordReady, bool TotpReady)
    {
        public bool Ready => Enabled && Online == true;
        public bool CanChange => PasswordReady && TotpReady;
    }
    public sealed record Change(bool? Enabled, int? Version, string? Reason, string? Totp);

    private User Actor => (User)HttpContext.Items["user"]!;
    private bool PasswordReady => !Actor.PasswordIsInitial && !PasswordPolicy.IsBootstrapPassword(Actor);
    private bool TotpReady => Actor.EnableTotpMfa && !string.IsNullOrEmpty(Actor.TotpSecret);

    private async Task<Feature> DescribeAsync(FeatureChange? change, CancellationToken ct, bool checkOnline = false)
    {
        var enabled = change?.Enabled == true;
        bool? online = module.Installed && (enabled || checkOnline) ? await module.ReadyAsync(ct) : null;
        return new(PaymentModule.Key, module.Installed, enabled, online, change?.Version ?? 0, PasswordReady, TotpReady);
    }

    [HttpGet]
    public async Task<IActionResult> List(CancellationToken ct, [FromQuery] bool checkOnline = false)
    {
        var change = await PaymentModule.Latest(db).FirstOrDefaultAsync(ct);
        return Ok(JSONResult.ResponseOk(new[] { await DescribeAsync(change, ct, checkOnline) }));
    }

    [HttpPut("{key}")]
    [EnableRateLimiting("userVerify")]
    [RequestSizeLimit(4096)]
    public async Task<IActionResult> Update(string key, Change request, CancellationToken ct)
    {
        if (key != PaymentModule.Key || (request.Enabled == true && !module.Installed)) return NotFound();
        var reason = request.Reason?.Trim();
        if (request.Enabled is not bool enabled || request.Version is not int version || version < 0
            || reason is not { Length: > 0 and <= 200 } || reason.Any(char.IsControl)) return BadRequest();
        if (!TotpReady || !PasswordReady) return Forbid();
        if (request.Totp is not { Length: 6 } || !request.Totp.All(char.IsAsciiDigit)
            || !new Totp(Base32Encoding.ToBytes(Actor.TotpSecret)).VerifyTotp(request.Totp, out var step,
                VerificationWindow.RfcSpecifiedNetworkDelay))
            return BadRequest(JSONResult.ResponseError("TOTP 验证码无效"));

        var current = await PaymentModule.Latest(db).FirstOrDefaultAsync(ct);
        if ((current?.Version ?? 0) != version || (current?.Enabled ?? false) == enabled) return Conflict();
        var change = new FeatureChange
        {
            Key = key, Enabled = enabled, Version = checked(version + 1), Reason = reason,
            ActorId = Actor.Id, TotpStep = step
        };
        db.FeatureChanges.Add(change);
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            // Includes racing first writes and reuse of a successful verification within a TOTP step.
            return Conflict(JSONResult.ResponseError("请刷新功能状态并使用新的 TOTP 验证码"));
        }
        return Ok(JSONResult.ResponseOk(await DescribeAsync(change, ct)));
    }

}
