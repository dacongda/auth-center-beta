using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Data;

namespace AuthCenter.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class GroupController(AuthCenterDbContext authCenterDbContext) : ControllerBase
    {
        private readonly AuthCenterDbContext _authCenterDbContext = authCenterDbContext;
        private ManagementScope Scope => ManagementScope.Current(HttpContext);

        [HttpGet("getGroupTree", Name = "GetGroupTree")]
        [Authorize(Roles = "admin,user")]
        public JSONResult GetGroupTree(int? topGroupId, string? returnType = "tree")
        {
            var query = ManagementScope.Current(HttpContext).Groups(_authCenterDbContext).AsNoTracking();
            if (topGroupId != null)
            {
                query = query.Where(group => group.Id == topGroupId || group.TopId == topGroupId);
            }

            var groupList = query.OrderBy(g => g.Id).ToList();
            if (returnType != "tree") return JSONResult.ResponseOk(groupList);

            var children = groupList.ToLookup(g => g.ParentId);
            foreach (var group in groupList)
            {
                group.IsLeaf = !children.Contains(group.Id);
                group.Children = group.IsLeaf ? null : children[group.Id].ToList();
            }
            return JSONResult.ResponseOk(children[0].ToList());
        }

        [HttpGet("getGroups", Name = "GetGroups")]
        [Authorize(Policy = ManagementScope.PlatformPolicy)]
        public JSONResult GetGroups(int page, int pageSize, string? sortBy, string? sortOrder)
        {
            var groups = _authCenterDbContext.PhysicalGroups.AsNoTracking();
            var roots = groups.Where(group => group.ParentId == 0);
            var parentCount = roots.Count();
            var parentGroups = roots.OrderBy(group => group.Id)
                .Skip((page - 1) * pageSize)
                .Take(pageSize)
                .ToList();
            var parentIds = parentGroups.Select(g => g.Id).ToList();
            parentGroups.AddRange(groups.Where(g => g.ParentId != 0 && parentIds.Contains(g.TopId ?? 0)));
            return JSONResult.ResponseList(parentGroups, parentCount);
        }

        [HttpGet("refreshGroupChain", Name = "RefreshGroupChain")]
        [Authorize(Policy = ManagementScope.PlatformPolicy)]
        public JSONResult RefreshChain()
        {
            using var transaction = _authCenterDbContext.Database.BeginTransaction(IsolationLevel.Serializable);
            var invalid = GroupHierarchy.Refresh(_authCenterDbContext.Group.ToList());
            _authCenterDbContext.SaveChanges();
            GroupHierarchy.OutOfScopeMemberships(_authCenterDbContext)
                .ExecuteUpdate(s => s.SetProperty(u => u.VirtualGroupIds, Array.Empty<int>()));
            transaction.Commit();
            return JSONResult.ResponseOk(invalid == 0 ? "成功执行" : $"已刷新，{invalid} 个群组的路径无效，请检查上级关系及群组名");
        }

        [HttpGet("getGroupWithApplication", Name = "GetGroupWithApplication")]
        [AllowAnonymous]
        public async Task<JSONResult> GetGroupWithApplication(string? groupName, string? clientId, int? applicationId)
        {
            var groups = _authCenterDbContext.PhysicalGroups.AsNoTracking();
            var applications = _authCenterDbContext.Application.AsNoTracking();
            if (clientId != null)
            {
                var (client, routeGroup) = LoginApplicationRoute.Resolve(applications, groups, clientId, _authCenterDbContext.VirtualGroups);
                if (client is null) return JSONResult.ResponseError("应用不存在");

                var allowed = LoginApplicationRoute.AllowedGroups(_authCenterDbContext, client).ToList();
                if (allowed.Count == 0) return JSONResult.ResponseError("该应用没有可登录的顶级组织，请联系管理员");
                var requested = routeGroup ?? groupName;
                var selected = LoginApplicationRoute.SelectGroup(allowed, requested);
                if (requested != null && selected is null) return JSONResult.ResponseError("组织不在应用许可列表内或未配置默认应用");

                // A client with several organizations can render its branding before the user chooses.
                // Once an organization is selected, the login page is organization-specific and offers no chooser.
                return LoginContext(selected, client, selected is null ? allowed : null);
            }

            Group? group;
            if (string.IsNullOrWhiteSpace(groupName))
            {
                // 裸访问登录页：使用系统设置的默认登录组织，失效时由解析服务回退 built-in。
                var resolution = await DefaultLoginOrganization.ResolveAsync(_authCenterDbContext);
                if (resolution.UserChoice)
                {
                    var eligible = await DefaultLoginOrganization.EligibleRootsAsync(_authCenterDbContext);
                    if (eligible.Count == 0) return JSONResult.ResponseError("没有可登录的顶级组织，请联系管理员");
                    if (eligible.Count > 1)
                    {
                        // 未预设组织：先返回可选的顶级组织和平台品牌，用户选择后再加载目标组织的登录配置。
                        var initial = eligible.FirstOrDefault(g => g.Name == ManagementScope.BuiltInName) ?? eligible[0];
                        var chooserApp = await applications.FirstOrDefaultAsync(a => a.Id == initial.DefaultApplicationId);
                        if (chooserApp is null) return JSONResult.ResponseError("应用不存在或未授权该组织");
                        return LoginContext(null, chooserApp, eligible);
                    }
                    group = eligible[0];
                }
                else
                {
                    group = resolution.Effective is { DefaultApplicationId: not null } effective ? effective : null;
                }
            }
            else
            {
                group = await groups.FirstOrDefaultAsync(g => g.Name == groupName && g.ParentId == 0 && g.DefaultApplicationId != null);
            }
            if (group is null) return JSONResult.ResponseError("群组不存在或未配置默认应用");
            if (applicationId.HasValue && applicationId != group.DefaultApplicationId)
                applications = applications.ForRoot(_authCenterDbContext, group.Id);
            var application = await applications.FirstOrDefaultAsync(app => app.Id == (applicationId ?? group.DefaultApplicationId));
            if (application is null) return JSONResult.ResponseError("应用不存在或未授权该组织");
            return LoginContext(group, application);
        }

        private JSONResult LoginContext(Group? selected, Application application, List<Group>? allowed = null)
        {
            var app = application.GetMaskedApplication();
            app.ProviderItems = [.. app.ProviderItems.Where(i => i.Type is "Captcha" or "Auth" or "Email" or "Phone" or "SMS")];
            var ids = app.ProviderItems.Where(i => i.Type is "Captcha" or "Auth").Select(i => i.ProviderId).ToList();
            if (ids.Count != 0)
            {
                app.Providers = _authCenterDbContext.Provider.AsNoTracking()
                    .Where(p => ids.Contains(p.Id) && (p.Type == "Captcha" || p.Type == "Auth"))
                    .Select(p => new Provider
                    {
                        Id = p.Id,
                        Name = p.Name,
                        DisplayName = p.DisplayName,
                        Type = p.Type,
                        SubType = p.SubType,
                        FaviconUrl = p.FaviconUrl,
                        ClientId = p.ClientId,
                        SceneId = p.SceneId,
                        AuthEndpoint = p.AuthEndpoint,
                        Scopes = p.Scopes
                    }).ToList();
            }

            return JSONResult.ResponseOk(new
            {
                Id = selected?.Id,
                Name = selected?.Name ?? "",
                DisplayName = selected?.DisplayName,
                DisableSignup = selected?.DisableSignup,
                PasswordMinLength = selected?.PasswordMinLength,
                PasswordRequiredCharacters = selected?.PasswordRequiredCharacters,
                DefaultApplicationId = selected?.DefaultApplicationId,
                DefaultApplication = app.GetMaskedApplicationObj(),
                LoginGroups = allowed?.Select(g => new { g.Name, g.DisplayName })
            });
        }

        [HttpGet(Name = "GetGroup")]
        [Authorize(Roles = "admin")]
        public JSONResult Get(int id)
        {
            var group = Scope.Groups(_authCenterDbContext).AsNoTracking().FirstOrDefault(g => g.Id == id);
            return group == null ? JSONResult.ResponseError("群组不存在或无权访问") : JSONResult.ResponseOk(group);
        }

        [HttpPost(Name = "AddGroup")]
        [Authorize(Roles = "admin")]
        public JSONResult Post(Group group) => SaveGroup(group, create: true);

        [HttpPut(Name = "UpdateGroup")]
        [Authorize(Roles = "admin")]
        public JSONResult Put(Group group) => SaveGroup(group, create: false);

        private JSONResult SaveGroup(Group input, bool create)
        {
            // Serialize competing reparent/delete operations. Read only the new ancestors, the actual
            // subtree and possible name conflicts. UNION also terminates on a pre-existing cycle.
            using var transaction = _authCenterDbContext.Database.BeginTransaction(IsolationLevel.Serializable);
            var scope = Scope;
            if (!scope.IsAdmin) return JSONResult.ResponseError("无权管理群组");
            // Organization administrators may only maintain existing subgroups inside their organization.
            if (!create && !scope.ManageablePhysicalGroups(_authCenterDbContext).Any(g => g.Id == input.Id))
                return JSONResult.ResponseError("请选择有管理权限的群组");
            if (!scope.IsPlatform && (input.ParentId <= 0
                || !scope.Groups(_authCenterDbContext).Any(g => g.Id == input.ParentId)))
                return JSONResult.ResponseError("请选择有管理权限的群组");
            var id = create ? 0 : input.Id;
            var name = input.Name?.Trim() ?? "";
            var ancestors = GroupHierarchy.AncestorIds(_authCenterDbContext, input.ParentId);
            var subtree = GroupHierarchy.SubtreeIds(_authCenterDbContext, id, requireRoot: false);
            var groups = _authCenterDbContext.PhysicalGroups
                .Where(g => g.Name == name || ancestors.Contains(g.Id) || subtree.Contains(g.Id)).ToList();
            var target = create ? new Group { Name = "" } : groups.FirstOrDefault(g => g.Id == id);
            if (target is null) return JSONResult.ResponseError("原群组不存在");
            var previousDefaultApplicationId = target.DefaultApplicationId;

            var moving = !create && input.ParentId != target.ParentId;
            var enforcingInitialPasswords = !create && input.ParentId == 0 && !target.RequireInitialPasswordChange
                && input.RequireInitialPasswordChange;
            var renamingRoot = !create && target.ParentId == 0 && target.Name != name;
            if (moving && target.ParentId == 0 && _authCenterDbContext.VirtualGroups.Any(v => v.RootGroupId == id))
                return JSONResult.ResponseError("请先处理该组织的虚拟群组再移动");
            var error = GroupHierarchy.Apply(groups, target, input);
            if (error != null) return JSONResult.ResponseError(error);
            if (input.DefaultApplicationId is int appId && appId != previousDefaultApplicationId)
            {
                var rootId = target.ParentId == 0 ? target.Id : target.TopId ?? 0;
                if (rootId > 0 && !_authCenterDbContext.Application.ForRoot(_authCenterDbContext, rootId).Any(a => a.Id == appId))
                    return JSONResult.ResponseError("默认应用必须已授权该群组");
            }
            if (renamingRoot)
                foreach (var child in _authCenterDbContext.VirtualGroups.Where(g => g.RootGroupId == id))
                    GroupHierarchy.SetVirtualChain(child, target);
            // 目标不再是可登录的顶级组织时，清除指向它的默认登录组织设置。
            if (!create && (target.ParentId != 0 || target.DefaultApplicationId is null))
                DefaultLoginOrganization.ClearIfMatches(_authCenterDbContext, target.Id);
            if (create) _authCenterDbContext.Group.Add(target);
            if (moving || enforcingInitialPasswords)
            {
                var members = _authCenterDbContext.User.Where(u => u.GroupId.HasValue && subtree.Contains(u.GroupId.Value));
                if (!moving) members = members.Where(u => u.PasswordIsInitial);
                members.ExecuteUpdate(set => set.SetProperty(u => u.SecurityStamp, u => Guid.NewGuid().ToString()));
                _authCenterDbContext.UserSessions.Where(s => members.Any(u => u.Id == s.UserId)).ExecuteDelete();
            }
            _authCenterDbContext.SaveChanges();
            if (moving)
                GroupHierarchy.OutOfScopeMemberships(_authCenterDbContext)
                    .Where(u => u.GroupId.HasValue && subtree.Contains(u.GroupId.Value))
                    .ExecuteUpdate(s => s.SetProperty(u => u.VirtualGroupIds, Array.Empty<int>()));
            transaction.Commit();
            return JSONResult.ResponseOk("成功");
        }

        [HttpDelete(Name = "DeleteGroup")]
        [Authorize(Roles = "admin")]
        public JSONResult Delete(int id)
        {
            using var transaction = _authCenterDbContext.Database.BeginTransaction(IsolationLevel.Serializable);
            var scope = Scope;
            if (!scope.IsAdmin) return JSONResult.ResponseError("无权管理群组");
            if (!scope.ManageablePhysicalGroups(_authCenterDbContext).Any(g => g.Id == id))
                return JSONResult.ResponseError("群组不存在或无权删除");
            var group = _authCenterDbContext.PhysicalGroups.SingleOrDefault(g => g.Id == id);
            if (group is null) return JSONResult.ResponseError("群组不存在");
            if (GroupHierarchy.IsBuiltIn(group)) return JSONResult.ResponseError("内置群组不能删除");
            if (_authCenterDbContext.Group.Any(g => g.ParentId == id)) return JSONResult.ResponseError("请先处理子群组");
            if (_authCenterDbContext.VirtualGroups.Any(v => v.RootGroupId == id)) return JSONResult.ResponseError("请先处理虚拟群组");
            if (_authCenterDbContext.User.Any(u => u.GroupId == id)) return JSONResult.ResponseError("请先处理归属用户");

            DefaultLoginOrganization.ClearIfMatches(_authCenterDbContext, id);
            // Deleting a group revokes its access; remove the dead ID from applications so it
            // cannot later hide the app from organization administrators or block a save.
            foreach (var application in _authCenterDbContext.Application.Where(a => a.GroupIds.Contains(id)).ToList())
            {
                application.GroupIds = application.GroupIds.Where(groupId => groupId != id).ToArray();
                if (application.GroupRoleRules is not null)
                    application.GroupRoleRules = application.GroupRoleRules.Where(rule => rule.GroupId != id).ToList();
                application.UpdatedAt = DateTime.UtcNow;
            }
            _authCenterDbContext.Group.Remove(group);
            _authCenterDbContext.SaveChanges();
            transaction.Commit();
            return JSONResult.ResponseOk("成功");
        }
    }
}
