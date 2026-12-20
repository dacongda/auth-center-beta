using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using System.Security.Cryptography;
using System.Text;

namespace AuthCenter.Services;

// 用哈希查找会话；仅在同一订单重试时解封原令牌，避免使已打开的收银台失效。
public sealed class PaymentSessions(AuthCenterDbContext db, IDataProtectionProvider keys)
{
    private static string NewToken(string prefix) => prefix + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
    public static string Hash(string token) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    private IDataProtector Protector(PaymentOrder order, string kind) =>
        keys.CreateProtector("AuthCenter.Payment.Session.v1", kind, order.OrderNo);

    public void Initialize(PaymentOrder order)
    {
        var token = NewToken("chk_");
        order.CheckoutToken = Protector(order, "checkout").Protect(token);
        order.CheckoutTokenHash = Hash(token);
        order.CheckoutTokenExpiresAt = DateTime.UtcNow.AddMinutes(30);
    }

    public string CheckoutToken(PaymentOrder order)
    {
        if (order.CheckoutToken == null || order.CheckoutTokenExpiresAt <= DateTime.UtcNow)
            throw new PaymentOrderException("支付会话不可重发，请查询原订单状态");
        try { return Protector(order, "checkout").Unprotect(order.CheckoutToken); }
        catch (CryptographicException) { throw new PaymentOrderException("支付会话密钥已变更，请重新下单"); }
    }

    public Task<PaymentOrder?> FindCheckoutAsync(string token, CancellationToken ct)
    {
        var hash = Hash(token);
        return db.PaymentOrders.SingleOrDefaultAsync(o => o.CheckoutTokenHash == hash, ct);
    }

    public async Task<string> TicketAsync(PaymentOrder order, CancellationToken ct)
    {
        // 只锁当前订单，防止多个结果页同时签发不同票据。
        await using var tx = await db.Database.BeginTransactionAsync(ct);
        var current = await db.PaymentOrders.FromSql($"SELECT * FROM payment_orders WHERE order_no = {order.OrderNo} FOR UPDATE")
            .AsNoTracking().SingleAsync(ct);
        if (current.Status != PaymentOrderService.Paid || current.ReturnMode != PaymentOrderService.AppTicket)
            throw new PaymentOrderException("订单不可签发票据");
        var protector = Protector(current, "ticket");
        if (current.TicketToken != null && current.PaidAt > DateTime.UtcNow.AddMinutes(-30))
        {
            try
            {
                var ticket = protector.Unprotect(current.TicketToken);
                if (await FindTicketAsync(ticket, current.ApplicationId, ct) != null) return ticket;
            }
            catch (CryptographicException) { /* rotate to a new ticket below */ }
        }

        var token = NewToken("ptk_");
        order.TicketToken = protector.Protect(token);
        db.PaymentTickets.Add(new PaymentTicket
        {
            TicketHash = Hash(token), OrderNo = order.OrderNo, ApplicationId = order.ApplicationId,
            ExpiresAt = DateTime.UtcNow.AddMinutes(10)
        });
        await db.SaveChangesAsync(ct);
        await tx.CommitAsync(ct);
        return token;
    }

    public Task<PaymentOrder?> FindTicketAsync(string ticket, int applicationId, CancellationToken ct)
    {
        var hash = Hash(ticket);
        return (from t in db.PaymentTickets
                join o in db.PaymentOrders on t.OrderNo equals o.OrderNo
                where t.TicketHash == hash && t.ExpiresAt > DateTime.UtcNow
                    && t.ApplicationId == applicationId && o.ApplicationId == applicationId && o.Status == PaymentOrderService.Paid
                select o).SingleOrDefaultAsync(ct);
    }
}
