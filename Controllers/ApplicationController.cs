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
    public class ApplicationController(AuthCenterDbContext db) : Controller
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
                    .Select(p => new { p.Id, p.Name, p.DisplayName, p.FaviconUrl, p.Type, p.SubType }).ToListAsync()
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

            // Check the persisted client before looking at the proposed group assignment. A concurrent
            // reassignment must not turn an authorized update into a write to a now-shared client.
            await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable);
            var ids = (application.GroupIds ?? []).Distinct().ToArray();
            Application? stored = null;
            if (!create)
            {
                stored = await scope.Applications(db).SingleOrDefaultAsync(a => a.Id == application.Id);
                if (stored == null) return JSONResult.ResponseError("无此应用");
                application.CreatedAt = stored.CreatedAt;
                application.GroupRoleRules ??= stored.GroupRoleRules?.Where(rule => ids.Contains(rule.GroupId)).ToList();
            }

            if (stored != null && !application.VirtualGroupIdsProvided) application.VirtualGroupIds = stored.VirtualGroupIds;
            var virtualIds = application.VirtualGroupIds.Distinct().ToArray();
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
                await transaction.CommitAsync();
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
            var deleted = await Applications.Where(a => a.Id == id && !db.Group.Any(g => g.DefaultApplicationId == a.Id))
                .ExecuteDeleteAsync();
            return deleted == 1 ? JSONResult.ResponseOk() : JSONResult.ResponseError("无此应用或应用仍被用作默认应用");
        }
    }
}
