using AuthCenter.Data;
using AuthCenter.Models;
using Microsoft.EntityFrameworkCore;

namespace AuthCenter.Services;

public static class PaymentBindingService
{
    public static IQueryable<PaymentOrder> OpenOrders(AuthCenterDbContext db) => db.PaymentOrders
        .Where(o => o.Status == PaymentOrderService.Pending || o.Status == PaymentOrderService.Paying);

    public static IQueryable<PaymentBinding> Reserved(AuthCenterDbContext db)
    {
        var open = OpenOrders(db);
        return db.PaymentBindings.Where(b => b.IsActive || open.Any(o =>
            o.ApplicationId == b.ApplicationId && o.ProviderId == b.ProviderId));
    }

    // Called inside the application's serializable save transaction.
    public static async Task<string?> ChangeAsync(AuthCenterDbContext db, int applicationId, int[] providerIds)
    {
        var open = OpenOrders(db);
        var rows = await db.PaymentBindings.Where(b => (b.ApplicationId == applicationId && b.IsActive) || providerIds.Contains(b.ProviderId))
            .Select(b => new { Binding = b, InFlight = open.Any(o => o.ApplicationId == b.ApplicationId && o.ProviderId == b.ProviderId) })
            .ToDictionaryAsync(row => row.Binding.ProviderId);
        if (rows.Values.Any(row => row.Binding.ApplicationId != applicationId && (row.Binding.IsActive || row.InFlight)))
            return "支付提供商已绑定其他应用或仍有未结束订单，请刷新后重试";

        var removed = rows.Keys.Except(providerIds).ToArray();
        if (removed.Length > 0 && await db.PaymentProducts.AnyAsync(p => p.ApplicationId == applicationId
            && p.Enabled && p.ProviderIds.Any(id => removed.Contains(id))))
            return "上架商品仍引用此支付提供商，请先修改或下架商品";

        foreach (var id in removed)
        {
            var row = rows[id];
            if (!row.InFlight) db.PaymentBindings.Remove(row.Binding);
            else
            {
                row.Binding.IsActive = false;
                row.Binding.DisabledAt = DateTime.UtcNow;
            }
        }
        foreach (var id in providerIds)
        {
            if (rows.TryGetValue(id, out var row) && (row.Binding.IsActive || row.InFlight))
            {
                row.Binding.IsActive = true;
                row.Binding.DisabledAt = null;
                continue;
            }
            // A released binding must never route the previous owner's callback URL to a new owner.
            var next = new PaymentBinding { ApplicationId = applicationId, ProviderId = id };
            if (row == null) db.PaymentBindings.Add(next);
            else db.Entry(row.Binding).CurrentValues.SetValues(next);
        }
        return null;
    }
}
