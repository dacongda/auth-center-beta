using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.Utils;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Data;

namespace AuthCenter.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [Authorize(Roles = "admin")]
    public class ApplicationController(AuthCenterDbContext db, PaymentModule? payment = null) : Controller
    {
        private ManagementScope Scope => ManagementScope.Current(HttpContext);
        private IQueryable<Application> Applications => Scope.Applications(db).AsNoTracking();

        [HttpGet("list", Name = "ListApplication")]
        public async Task<JSONResult> List(int page, int pageSize)
        {
            var query = Applications;
            var appList = await query.Select(app => new { app.Id, app.Name, app.ClientId, app.DisplayName })
                .OrderBy(e => e.Id).Skip((page - 1) * pageSize).Take(pageSize).ToListAsync();
            var count = await query.CountAsync();
            return JSONResult.ResponseList(appList, count);
        }

        [HttpGet(Name = "GetApplication")]
        public async Task<JSONResult> Get(int id)
        {
            var app = await Applications.FirstOrDefaultAsync(app => app.Id == id);
            if (app != null && Scope.IsPlatform && payment?.Installed == true
                && await PaymentModule.Latest(db).FirstOrDefaultAsync() is { Enabled: true } feature)
            {
                app.PaymentVersion = feature.Version;
                var bound = await db.PaymentBindings.Where(b => b.ApplicationId == id && b.IsActive).Select(b => b.ProviderId).ToListAsync();
                app.ProviderItems.AddRange(bound.Select(providerId => new ProviderItem { ProviderId = providerId, Type = "Payment" }));
            }
            return app is null ? JSONResult.ResponseError("无此应用") : JSONResult.ResponseOk(app);
        }

        [HttpGet("getApplicationsByGroupId", Name = "GetApplicationsByGroupId")]
        public async Task<JSONResult> GetByGroup(int groupId)
        {
            var apps = await Applications.ForRoot(db, groupId)
                .Select(app => new { app.Id, app.Name }).ToListAsync();
            return JSONResult.ResponseOk(apps);
        }

        // An organization may reuse references assigned to its own clients and the built-in defaults,
        // without being granted access to global certificate/provider management or credential fields.
        private async Task<(IQueryable<Cert> Certs, IQueryable<Provider> Providers)> AvailableReferences()
        {
            if (Scope.IsPlatform) return (db.Cert, db.Provider);
            var references = await Applications.Select(a => new { a.CertId, a.ProviderItems }).ToListAsync();
            var certIds = references.Select(a => a.CertId).Append(1).Distinct().ToArray();
            var providerIds = references.SelectMany(a => a.ProviderItems).Select(p => p.ProviderId).Distinct().ToArray();
            return (db.Cert.Where(c => certIds.Contains(c.Id)),
                db.Provider.Where(p => providerIds.Contains(p.Id) || (p.Name == "captcha_default" && p.Type == "Captcha" && p.SubType == "Default")));
        }

        [HttpGet("options")]
        public async Task<JSONResult> Options()
        {
            var (certs, providers) = await AvailableReferences();
            var enabled = Scope.IsPlatform && payment?.Installed == true && await PaymentModule.Latest(db).Select(c => c.Enabled).FirstOrDefaultAsync();
            if (!enabled) providers = providers.Where(p => p.Type != "Payment");
            var reserved = PaymentBindingService.Reserved(db);
            // Fetch unique role names per direct group, not the accounts that hold them.
            var memberRoles = await (from user in Scope.Users(db)
                                     where user.GroupId.HasValue && !user.IsForbidden
                                     from role in user.Roles
                                     select new { GroupId = user.GroupId!.Value, Role = role })
                .Distinct().ToListAsync();
            return JSONResult.ResponseOk(new
            {
                virtualGroups = await Scope.VirtualGroups(db).OrderBy(v => v.RootGroup.Name).ThenBy(v => v.Name)
                    .Select(v => new { v.Id, v.Name, v.RootGroupId, RootGroupName = v.RootGroup.Name }).ToListAsync(),
                groupMemberRoles = memberRoles.GroupBy(row => row.GroupId).ToDictionary(group => group.Key,
                    group => AccountSecurity.BusinessRoles(group.Select(row => row.Role)).Order(StringComparer.Ordinal)),
                certs = await certs.OrderBy(c => c.Id).Select(c => new { c.Id, c.Name, c.CryptoAlgorithm }).ToListAsync(),
                providers = await providers.OrderBy(p => p.Id)
                    .Select(p => new { p.Id, p.Name, p.DisplayName, p.FaviconUrl, p.Type, p.SubType,
                        boundApplicationId = p.Type == "Payment" ? reserved.Where(b => b.ProviderId == p.Id)
                            .Select(b => (int?)b.ApplicationId).FirstOrDefault() : null }).ToListAsync()
            });
        }

        [HttpPost(Name = "AddApp")]
        public Task<JSONResult> Add(Application application) => Save(application, create: true);

        [HttpPut(Name = "UpadteApp")]
        public Task<JSONResult> Update(Application application) => Save(application, create: false);

        private async Task<JSONResult> Save(Application application, bool create)
        {
            var scope = Scope;
            if (!scope.IsAdmin) return JSONResult.ResponseError("无权管理应用");
            if ((create ? application.Id != 0 : application.Id <= 0) || application.Cert != null)
                return JSONResult.ResponseError("无效的应用或证书参数");
            if (application.RedirectUrls?.Any(url => !RedirectUriPolicy.IsValidRegistration(url)) == true)
                return JSONResult.ResponseError("重定向地址必须是完整 HTTP(S) 地址；通配符仅支持站点根路径 /*");
            if (application.SamlRedirects.Any(mapping => !RedirectUriPolicy.IsConcrete(mapping.RedirectUrl)))
                return JSONResult.ResponseError("SAML 映射须使用具体的 HTTP(S) 回调地址");

            var paymentIds = application.ProviderItems.Where(p => p.Type == "Payment").Select(p => p.ProviderId).Distinct().ToArray();
            var feature = await PaymentModule.Latest(db).FirstOrDefaultAsync();
            var paymentFeatureEnabled = scope.IsPlatform && payment?.Installed == true && feature?.Enabled == true;
            var activePaymentIds = create ? [] : await db.PaymentBindings
                .Where(b => b.ApplicationId == application.Id && b.IsActive).Select(b => b.ProviderId).ToArrayAsync();
            var changePayment = paymentFeatureEnabled && !activePaymentIds.Order().SequenceEqual(paymentIds.Order());
            if (!scope.IsPlatform || !paymentFeatureEnabled)
            {
                if (paymentIds.Length > 0 || application.PaymentVersion != null)
                    return JSONResult.ResponseError("支付服务未启用或无权管理支付配置");
                changePayment = false;
            }
            else if (changePayment)
            {
                if (application.PaymentVersion == null || feature!.Version != application.PaymentVersion)
                    return JSONResult.ResponseError("支付功能状态已变更，请刷新后重试");
                var addingPayment = paymentIds.Except(activePaymentIds).Any();
                if (addingPayment && !await payment!.ReadyAsync(HttpContext.RequestAborted))
                    return JSONResult.ResponseError("支付服务尚未就绪");
            }
            if (paymentFeatureEnabled)
            {
                var submittedIds = application.ProviderItems.Select(p => p.ProviderId).ToArray();
                var paymentRows = await db.Provider.Where(p => p.Type == "Payment" && submittedIds.Contains(p.Id))
                    .Select(p => p.Id).ToListAsync();
                if (!paymentRows.Order().SequenceEqual(paymentIds.Order()) ||
                    application.ProviderItems.Any(i => i.Type != "Payment" && paymentIds.Contains(i.ProviderId)))
                    return JSONResult.ResponseError("支付提供商类型不匹配");
            }
            application.ProviderItems.RemoveAll(p => p.Type == "Payment");

            // Check the persisted client before looking at the proposed group assignment. A concurrent
            // reassignment must not turn an authorized update into a write to a now-shared client.
            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var submittedGroupIds = (application.GroupIds ?? []).Distinct().ToArray();
            // Old databases can contain group IDs left behind by groups that no longer exist.
            // They grant nothing, so drop them instead of letting them block an otherwise valid
            // edit (platform administrators) or hide an app from its organization.
            var submittedRuleIds = (application.GroupRoleRules ?? [])
                .Where(rule => rule is not null).Select(rule => rule.GroupId).ToArray();
            var referencedIds = submittedGroupIds.Concat(submittedRuleIds).Distinct().ToArray();
            var existingReferencedIds = await db.PhysicalGroups
                .Where(group => referencedIds.Contains(group.Id)).Select(group => group.Id).ToArrayAsync();
            var ids = submittedGroupIds.Where(existingReferencedIds.Contains).ToArray();
            if (application.GroupRoleRules is not null)
                application.GroupRoleRules = application.GroupRoleRules
                    .Where(rule => rule is not null && existingReferencedIds.Contains(rule.GroupId)).ToList();
            Application? stored = null;
            if (!create)
            {
                stored = await scope.Applications(db).SingleOrDefaultAsync(a => a.Id == application.Id);
                if (stored == null) return JSONResult.ResponseError("无此应用");
                application.CreatedAt = stored.CreatedAt;
                application.GroupRoleRules ??= stored.GroupRoleRules?.Where(rule => ids.Contains(rule.GroupId)).ToList();
            }

            if (stored != null && !application.VirtualGroupIdsProvided) application.VirtualGroupIds = stored.VirtualGroupIds;
            var submittedVirtualIds = application.VirtualGroupIds.Distinct().ToArray();
            var existingVirtualIds = await db.VirtualGroups
                .Where(group => submittedVirtualIds.Contains(group.Id)).Select(group => group.Id).ToArrayAsync();
            var virtualIds = submittedVirtualIds.Where(existingVirtualIds.Contains).ToArray();
            if ((!scope.IsPlatform && ids.Length == 0 && virtualIds.Length == 0)
                || await scope.Groups(db).CountAsync(g => ids.Contains(g.Id)) != ids.Length
                || await scope.VirtualGroups(db).CountAsync(g => virtualIds.Contains(g.Id)) != virtualIds.Length)
                return JSONResult.ResponseError("请选择有管理权限的群组");
            application.GroupIds = ids;
            application.VirtualGroupIds = virtualIds;
            application.GroupRoleRules ??= [];
            if (ApplicationRolePolicy.NormalizeRules(application) is { } error)
                return JSONResult.ResponseError(error);

            if (!scope.IsPlatform)
            {
                var (certs, providers) = await AvailableReferences();
                if (!await certs.AnyAsync(c => c.Id == application.CertId)) return JSONResult.ResponseError("不可用的证书");
                var providerIds = application.ProviderItems.Select(p => p.ProviderId).Distinct().ToArray();
                var types = await providers.Where(p => providerIds.Contains(p.Id)).ToDictionaryAsync(p => p.Id, p => p.Type);
                if (application.ProviderItems.Any(p => !types.TryGetValue(p.ProviderId, out var type) || type != p.Type))
                    return JSONResult.ResponseError("不可用的提供商");
            }

            if (create) application.CreatedAt = DateTime.UtcNow;
            application.UpdatedAt = DateTime.UtcNow;
            if (stored is null) db.Application.Add(application);
            else
            {
                // Track the original JSON collections so EF can replace or clear them without
                // attaching detached items whose ordinal keys aren't part of the HTTP payload.
                db.Entry(stored).CurrentValues.SetValues(application);
                stored.GroupRoleRules = application.GroupRoleRules;
                stored.LoginMethods = application.LoginMethods;
                stored.LoginFormSetting = application.LoginFormSetting;
                stored.ProviderItems = application.ProviderItems;
                stored.SamlRedirects = application.SamlRedirects;
                stored.SamlAttributes = application.SamlAttributes;
                stored.Theme = application.Theme;
            }
            try
            {
                await db.SaveChangesAsync();
                if (changePayment)
                {
                    if (await PaymentBindingService.ChangeAsync(db, application.Id, paymentIds) is { } bindingError)
                        return JSONResult.ResponseError(bindingError);
                    await db.SaveChangesAsync();
                }
                await transaction.CommitAsync();
            }
            catch (DbUpdateException ex) when (changePayment && ex.InnerException is Npgsql.PostgresException { ConstraintName: "pk_payment_bindings" })
            {
                return JSONResult.ResponseError("支付提供商已绑定其他应用，请刷新后重试");
            }
            catch (DbUpdateException)
            {
                return JSONResult.ResponseError("保存失败，请检查客户端 ID 和应用配置后重试");
            }
            return JSONResult.ResponseOk();
        }

        [HttpDelete(Name = "DeleteApp")]
        public async Task<JSONResult> Delete(int id)
        {
            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var target = Applications.Where(a => a.Id == id && !db.Group.Any(g => g.DefaultApplicationId == a.Id));
            if (!await target.AnyAsync()) return JSONResult.ResponseError("无此应用或应用仍被用作默认应用");
            var bindings = db.PaymentBindings.Where(b => b.ApplicationId == id);
            if (await bindings.AnyAsync(b => b.IsActive)) return JSONResult.ResponseError("请先解除应用的支付提供商绑定");
            if (await db.PaymentProducts.AnyAsync(p => p.ApplicationId == id)) return JSONResult.ResponseError("支付商品仍引用此应用");
            if (await PaymentBindingService.OpenOrders(db).AnyAsync(o => o.ApplicationId == id))
                return JSONResult.ResponseError("应用仍有未结束的支付订单");
            if (await db.PaymentNotifications.AnyAsync(n => n.ApplicationId == id && n.DeliveredAt == null
                && n.Attempts < PaymentWebhookDispatcher.MaxAttempts)) return JSONResult.ResponseError("应用仍有待发送的支付通知");
            if (await db.PaymentTickets.AnyAsync(t => t.ApplicationId == id && t.ExpiresAt > DateTime.UtcNow))
                return JSONResult.ResponseError("应用仍有未过期的支付票据");
            await bindings.Where(b => !b.IsActive).ExecuteDeleteAsync();
            if (await target.ExecuteDeleteAsync() != 1) return JSONResult.ResponseError("应用已变更，请刷新后重试");
            await transaction.CommitAsync();
            return JSONResult.ResponseOk();
        }
    }
}
