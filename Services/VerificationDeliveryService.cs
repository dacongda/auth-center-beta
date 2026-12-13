using AuthCenter.Models;
using AuthCenter.Providers.SMSProvider;
using AuthCenter.Utils;
using StackExchange.Redis;
using System.Security.Cryptography;
using System.Text;

namespace AuthCenter.Services;

public sealed record VerificationDeliveryResult(string Id, string Error)
{
    public bool Success => Error.Length == 0;
}

public sealed class VerificationDeliveryService(IVerificationCodeService codes, IDatabase redis)
{
    public async Task<VerificationDeliveryResult> SendAsync(Provider provider, VerificationCodeContext context,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var type = VerificationCodeService.NormalizeType(context.Type);
        if (type.Length == 0 || string.IsNullOrWhiteSpace(context.Destination)) return new("", "目的地址或验证类型错误");
        var destination = context.Destination.Trim();
        var normalized = type == "Email" ? destination.ToUpperInvariant() : destination;
        var cooldownKey = "HuiPass:CodeCooldown:" + type + ":" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)));
        var owner = Guid.NewGuid().ToString("N");
        // Redis mutations have no cancellation contract: observe their result before deciding to roll back.
        if (!await redis.StringSetAsync(cooldownKey, owner, TimeSpan.FromSeconds(60), When.NotExists))
            return new("", "未过冷却期");
        var sent = false;
        var sendStarted = false;
        var deliveryUncertain = false;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var code = RandomNumberGenerator.GetInt32(100000, 1000000).ToString();
            sendStarted = true;
            if (type == "Email")
            {
                sent = await EmailUtils.SendEmailAsync(provider.ConfigureUrl!, provider.Port!.Value, provider.EnableSSL!.Value,
                    provider.ClientId!, provider.ClientSecret!, destination, provider.Subject!, (provider.Body ?? "").Replace("%code%", code),
                    cancellationToken);
            }
            else
            {
                // This SDK cannot cancel a send. Await its real result so cancellation cannot clear
                // the cooldown while an SMS is still being delivered.
                sent = await ISMSProvider.GetSMSProvider(provider).SendSMS(destination, [code]);
            }
            if (!sent) return new("", "发送失败");
            cancellationToken.ThrowIfCancellationRequested();
            return new(await codes.CreateAsync(context, code), "");
        }
        catch (OperationCanceledException) when (sendStarted && cancellationToken.IsCancellationRequested)
        {
            // SMTP may already have accepted the message when cancellation interrupts its reply/disconnect.
            deliveryUncertain = true;
            throw;
        }
        finally
        {
            // Keep the normal cooldown when delivery succeeded or its outcome is unknown after cancellation.
            if (!sent && !deliveryUncertain)
                await redis.ScriptEvaluateAsync("if redis.call('GET',KEYS[1]) == ARGV[1] then return redis.call('DEL',KEYS[1]) else return 0 end",
                    [cooldownKey], [owner]);
        }
    }
}
