using AuthCenter.Data;
using AuthCenter.Handler;
using AuthCenter.Models;
using AuthCenter.Providers.StorageProvider;
using AuthCenter.Services;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using AuthCenter.ViewModels.Response;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Cors;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using NPOI.SS.UserModel;
using NPOI.XSSF.UserModel;
using SkiaSharp;
using System.ComponentModel.DataAnnotations;
using System.Text.Json;

namespace AuthCenter.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class UserController : Controller
    {
        private readonly ILogger<UserController> _logger;
        private readonly IDistributedCache _cache;
        private readonly AuthCenterDbContext _authCenterDbContext;
        private readonly IConfiguration _configuration;
        private readonly IVerificationCodeService _verificationCodes;
        private ManagementScope Scope => ManagementScope.Current(HttpContext);
        private IQueryable<User> EditableUsers => User.IsInRole("admin")
            ? Scope.Users(_authCenterDbContext)
            : _authCenterDbContext.User.Where(u => u.Id == User.Identity!.Name);

        public UserController(ILogger<UserController> logger, IDistributedCache cache, AuthCenterDbContext authCenterDbContext, IConfiguration configuration, IVerificationCodeService verificationCodes)
        {
            _logger = logger;
            _cache = cache;
            _authCenterDbContext = authCenterDbContext;
            _configuration = configuration;
            _verificationCodes = verificationCodes;
        }

        [HttpGet("list", Name = "GetUserList")]
        [Authorize(Roles = "admin")]
        public JSONResult List(int page, int pageSize, string? parentChain, string? sortBy, string? sortOrder,
            int? virtualGroupId = null)
        {
            var scope = Scope;
            var query = scope.Users(_authCenterDbContext).AsNoTracking();
            if (parentChain != null)
            {
                query = query.Where(u => u.Group != null && (u.Group.ParentChain == parentChain
                    || u.Group.ParentChain.StartsWith(parentChain + "/")));
            }
            if (virtualGroupId is int id)
            {
                // Filter before counting/paging. Keep array containment indexable, and disregard stale IDs.
                var roots = scope.VirtualGroups(_authCenterDbContext).Where(g => g.Id == id).Select(g => g.RootGroupId);
                query = query.Where(u => u.VirtualGroupIds.Contains(id) && u.Group != null && !u.Group.IsVirtual
                    && roots.Contains(u.Group.ParentId == 0 ? u.Group.Id : u.Group.TopId ?? 0));
            }
            var count = query.Count();
            var users = query.OrderBy(e => e.Id).Skip((page - 1) * pageSize)
                .Take(pageSize).Select(user => new
                {
                    user.Id, user.Email, user.Name, user.Phone, user.GroupId, groupName = user.Group!.Name,
                    user.VirtualGroupIds,
                    rootId = user.Group == null || user.Group.IsVirtual ? 0
                        : user.Group.ParentId == 0 ? user.Group.Id : user.Group.TopId ?? 0,
                    isAdmin = user.IsAdmin && user.Group != null && user.Group.ParentId == 0
                }).ToList();

            // Resolve only IDs on this page. A stale membership must not show a different organization's name.
            var ids = users.SelectMany(u => u.VirtualGroupIds).Distinct().ToArray();
            Dictionary<(int RootId, int Id), string> names = ids.Length == 0 ? [] : scope.VirtualGroups(_authCenterDbContext)
                .Where(g => ids.Contains(g.Id)).Select(g => new { g.RootGroupId, g.Id, g.Name })
                .ToDictionary(g => (g.RootGroupId, g.Id), g => g.Name);
            var list = users.Select(u => new
            {
                u.Id, u.Email, u.Name, u.Phone, u.GroupId, u.groupName, u.isAdmin,
                virtualGroupNames = u.VirtualGroupIds.Select(id => names.GetValueOrDefault((u.rootId, id)))
                    .OfType<string>().ToArray()
            }).ToList();
            return JSONResult.ResponseList(list, count);
        }

        [HttpGet(Name = "GetUser")]
        [Authorize(Roles = "admin")]
        public async Task<JSONResult> Get(string id)
        {
            var user = await Scope.Users(_authCenterDbContext).AsNoTracking().FirstOrDefaultAsync(u => u.Id == id);
            return user is null
                ? JSONResult.ResponseError("无此用户")
                : JSONResult.ResponseOk(UserProfileResponse.FromUser(user));
        }

        [HttpPost(Name = "AddUser")]
        [Authorize(Roles = "admin")]
        public async Task<JSONResult> Add(CreateUserRequest request)
        {
            if (string.IsNullOrWhiteSpace(request.Id) || string.IsNullOrWhiteSpace(request.Name))
                return JSONResult.ResponseError("用户ID和姓名不能为空");
            if (!await Scope.CanAssignAsync(_authCenterDbContext, request.GroupId))
                return JSONResult.ResponseError("请选择有管理权限的群组");
            if (await _authCenterDbContext.User.AnyAsync(u => u.Id == request.Id))
                return JSONResult.ResponseError("用户ID不可用");

            try
            {
                var policy = await PasswordPolicy.SettingsAsync(_authCenterDbContext, request.GroupId);
                _authCenterDbContext.User.Add(AccountSecurity.Create(request, policy.MinimumLength, policy.RequiredCharacters));
                await _authCenterDbContext.SaveChangesAsync();
            }
            catch (ValidationException exception)
            {
                return JSONResult.ResponseError(exception.Message);
            }
            catch (DbUpdateException)
            {
                // Also covers a concurrent duplicate-ID create. Never upsert over an existing account.
                return JSONResult.ResponseError("创建失败，请检查用户ID、邮箱或手机号是否已存在");
            }
            return JSONResult.ResponseOk("成功");
        }

        [HttpPost("importUser", Name = "ImportUser")]
        [Authorize(Roles = "admin")]
        public async Task<JSONResult> ImportUser([FromForm] int? groupId)
        {
            var file = Request.Form.Files.FirstOrDefault();
            if (file is null || file.Length == 0) return JSONResult.ResponseError("空Excel");
            if (file.Length > 10 * 1024 * 1024) return JSONResult.ResponseError("Excel不能超过10MB");
            int? targetGroupId = groupId > 0 ? groupId : null;
            if (!await Scope.CanAssignAsync(_authCenterDbContext, targetGroupId))
                return JSONResult.ResponseError("请选择有管理权限的群组");

            using var stream = file.OpenReadStream();
            using var workbook = new XSSFWorkbook(stream);
            if (workbook.NumberOfSheets == 0) return JSONResult.ResponseError("空Excel");
            var sheet = workbook.GetSheetAt(0);
            var headerRow = sheet.GetRow(sheet.FirstRowNum);
            if (headerRow is null) return JSONResult.ResponseError("Excel缺少表头");
            if (sheet.LastRowNum - sheet.FirstRowNum > 5000) return JSONResult.ResponseError("每次最多导入5000个用户");

            var formatter = new DataFormatter();
            var headers = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (var index = 0; index < headerRow.LastCellNum; index++)
            {
                var header = formatter.FormatCellValue(headerRow.GetCell(index)).Trim();
                if (header.Length == 0) continue;
                if (!AccountImportRow.AllowedColumns.Contains(header))
                    return JSONResult.ResponseError($"不允许导入列：{header}");
                if (!headers.TryAdd(header, index)) return JSONResult.ResponseError($"重复的Excel列：{header}");
            }
            if (!headers.ContainsKey("Id")) return JSONResult.ResponseError("Excel缺少Id列");

            var rows = new List<(int Number, AccountImportRow Account)>();
            var failures = new List<object>();
            var seenIds = new HashSet<string>(StringComparer.Ordinal);
            for (var index = sheet.FirstRowNum + 1; index <= sheet.LastRowNum; index++)
            {
                var row = sheet.GetRow(index);
                if (row is null) continue;
                var cells = headers.ToDictionary(h => h.Key,
                    h => (string?)formatter.FormatCellValue(row.GetCell(h.Value)), StringComparer.OrdinalIgnoreCase);
                if (cells.Values.All(string.IsNullOrWhiteSpace)) continue;
                try
                {
                    var account = AccountImportRow.Parse(cells);
                    if (!seenIds.Add(account.Id)) throw new ValidationException("同一文件包含重复用户ID");
                    rows.Add((index + 1, account));
                }
                catch (ValidationException exception)
                {
                    failures.Add(new { Row = index + 1, Id = cells.GetValueOrDefault("Id"), Name = cells.GetValueOrDefault("Name"), Message = exception.Message });
                }
            }
            if (rows.Count == 0 && failures.Count == 0) return JSONResult.ResponseError("没有可导入的用户");
            if (failures.Count != 0) return ImportValidationFailure(failures);

            var ids = rows.Select(row => row.Account.Id).ToArray();
            // Verify source ownership as well as the destination before staging any change in this batch.
            var existingUsers = await Scope.Users(_authCenterDbContext).Where(u => ids.Contains(u.Id)).ToDictionaryAsync(u => u.Id);
            if (!Scope.IsPlatform)
            {
                var newIds = ids.Except(existingUsers.Keys).ToArray();
                if (newIds.Length > 0 && await _authCenterDbContext.User.AnyAsync(u => newIds.Contains(u.Id)))
                    return JSONResult.ResponseError("导入包含不可用的用户ID，未写入任何用户");
            }
            var importedUsers = new List<User>();
            var changedIds = new List<string>();
            var passwordSettings = new Dictionary<int, PasswordPolicy.Settings>();
            async Task<PasswordPolicy.Settings> PasswordSettings(int? id)
            {
                var key = id ?? 0;
                if (!passwordSettings.TryGetValue(key, out var policy))
                    passwordSettings[key] = policy = await PasswordPolicy.SettingsAsync(_authCenterDbContext, id);
                return policy;
            }
            foreach (var row in rows)
            {
                try
                {
                    if (existingUsers.TryGetValue(row.Account.Id, out var existing))
                    {
                        var policy = row.Account.Password is null ? PasswordPolicy.DefaultSettings()
                            : await PasswordSettings(groupId.HasValue ? targetGroupId : existing.GroupId);
                        if (row.Account.ApplyTo(existing, targetGroupId, User, groupId.HasValue, policy.MinimumLength, policy.RequiredCharacters)) changedIds.Add(existing.Id);
                        importedUsers.Add(existing);
                    }
                    else
                    {
                        // New accounts require their own Name and plaintext Password; updates may omit either.
                        if (string.IsNullOrWhiteSpace(row.Account.Name)) throw new ValidationException("新用户姓名不能为空");
                        var policy = await PasswordSettings(targetGroupId);
                        var added = row.Account.Create(targetGroupId, policy.MinimumLength, policy.RequiredCharacters);
                        _authCenterDbContext.User.Add(added);
                        importedUsers.Add(added);
                    }
                }
                catch (ValidationException exception)
                {
                    failures.Add(new { Row = row.Number, row.Account.Id, row.Account.Name, Message = exception.Message });
                }
            }
            // Validate the whole file before saving anything. All accepted rows commit or roll back together.
            if (failures.Count != 0) return ImportValidationFailure(failures);
            List<UserSession> sessions;
            await using (var transaction = await _authCenterDbContext.Database.BeginTransactionAsync())
            {
                try
                {
                    // Parsing and hashing a large workbook may take time; its destination may have moved.
                    if (!await Scope.CanAssignAsync(_authCenterDbContext, targetGroupId))
                        return JSONResult.ResponseError("目标群组已变更，未写入任何用户");
                    sessions = await _authCenterDbContext.UserSessions.Where(s => changedIds.Contains(s.UserId)).AsNoTracking().ToListAsync();
                    await _authCenterDbContext.UserSessions.Where(s => changedIds.Contains(s.UserId)).ExecuteDeleteAsync();
                    await _authCenterDbContext.SaveChangesAsync();
                    if (groupId.HasValue && changedIds.Count > 0)
                        await GroupHierarchy.OutOfScopeMemberships(_authCenterDbContext).Where(u => changedIds.Contains(u.Id))
                            .ExecuteUpdateAsync(s => s.SetProperty(u => u.VirtualGroupIds, Array.Empty<int>()));
                    await transaction.CommitAsync();
                }
                catch (DbUpdateException)
                {
                    return JSONResult.ResponseError("导入失败，请检查用户ID、邮箱、手机号和群组；未写入任何用户");
                }
            }
            await RemoveSessionCachesAsync(sessions);
            return JSONResult.ResponseOk(new
            {
                SuccessImportList = importedUsers.Select(u => new { u.Id, u.Name, u.Email, u.Phone, u.Roles, u.IsAdmin }),
                FailImportList = Array.Empty<object>(),
                CreatedCount = importedUsers.Count(u => !existingUsers.ContainsKey(u.Id)),
                UpdatedCount = existingUsers.Count,
            });
        }

        private static JSONResult ImportValidationFailure(List<object> failures) => new()
        {
            code = -1,
            message = "导入校验失败，未写入任何用户",
            data = new { SuccessImportList = Array.Empty<object>(), FailImportList = failures },
        };

        [HttpPut(Name = "UpdateUser")]
        [Authorize(Roles = "admin,user")]
        public async Task<JSONResult> Update(UpdateUserRequest request)
        {
            if (!AccountSecurity.CanUpdate(User, request.Id)) return JSONResult.ResponseError("无权修改");
            if (string.IsNullOrWhiteSpace(request.Name)) return JSONResult.ResponseError("姓名不能为空");
            var admin = User.IsInRole("admin");
            if (admin && request.GroupIdProvided && !await Scope.CanAssignAsync(_authCenterDbContext, request.GroupId))
                return JSONResult.ResponseError("请选择有管理权限的群组");

            var user = await EditableUsers.FirstOrDefaultAsync(u => u.Id == request.Id);
            if (user is null) return JSONResult.ResponseError("无此用户");
            var oldGroupId = user.GroupId;
            if (!admin && !string.IsNullOrEmpty(request.NewPassword)) return JSONResult.ResponseError("只有管理员可以重设密码");
            bool changed;
            try
            {
                var policy = string.IsNullOrEmpty(request.NewPassword) ? PasswordPolicy.DefaultSettings()
                    : await PasswordPolicy.SettingsAsync(_authCenterDbContext, request.GroupIdProvided ? request.GroupId : oldGroupId);
                changed = AccountSecurity.ApplyUpdate(user, request, User, policy.MinimumLength, policy.RequiredCharacters);
            }
            catch (ValidationException exception) { return JSONResult.ResponseError(exception.Message); }
            List<UserSession> sessions = [];
            await using (var transaction = await _authCenterDbContext.Database.BeginTransactionAsync())
            {
                try
                {
                    if (changed)
                    {
                        sessions = await _authCenterDbContext.UserSessions.Where(s => s.UserId == user.Id).AsNoTracking().ToListAsync();
                        await _authCenterDbContext.UserSessions.Where(s => s.UserId == user.Id).ExecuteDeleteAsync();
                    }
                    await _authCenterDbContext.SaveChangesAsync();
                    if (oldGroupId != user.GroupId)
                        await GroupHierarchy.OutOfScopeMemberships(_authCenterDbContext).Where(u => u.Id == user.Id)
                            .ExecuteUpdateAsync(s => s.SetProperty(u => u.VirtualGroupIds, Array.Empty<int>()));
                    await transaction.CommitAsync();
                }
                catch (DbUpdateException)
                {
                    return JSONResult.ResponseError("更新失败，请检查邮箱、手机号是否重复或重新加载用户");
                }
            }
            await RemoveSessionCachesAsync(sessions);
            return changed && user.Id == User.Identity?.Name
                ? JSONResult.ResponseOk(new { requireReLogin = true }, "安全信息已修改，请重新登录")
                : JSONResult.ResponseOk("成功");
        }

        [HttpPost("updateSafeInfo", Name = "UpdateSafeInfo")]
        [Authorize(Roles = "admin,user")]
        public async Task<JSONResult> UpdateSafeInfo(ModifySafeInfoRequest request)
        {
            if (request.Type is not ("Email" or "Phone" or "Password")) return JSONResult.ResponseError("未知类型");
            if (HttpContext.Items["user"] is not User authenticatedUser || string.IsNullOrWhiteSpace(request.VerifyCode))
                return JSONResult.ResponseError("认证失效");
            var curUser = await _authCenterDbContext.User.AsNoTracking().FirstOrDefaultAsync(u => u.Id == User.Identity!.Name);
            if (!AccountSecurity.IsCurrent(curUser, authenticatedUser.SecurityStamp)) return JSONResult.ResponseError("认证失效");

            var ticketKey = $"Auth:Verify:{request.Type}:{request.VerifyCode}";
            var ticketJson = await _cache.GetStringAsync(ticketKey);
            CachedUser? ticket;
            try
            {
                ticket = string.IsNullOrWhiteSpace(ticketJson) ? null : JsonSerializer.Deserialize<CachedUser>(ticketJson);
            }
            catch (JsonException)
            {
                return JSONResult.ResponseError("认证失效");
            }
            if (ticket is null || ticket.Id != curUser!.Id || ticket.SessionId != HttpContext.Session.Id
                || !AccountSecurity.IsCurrent(curUser, ticket.SecurityStamp))
                return JSONResult.ResponseError("认证失效");
            var app = await _authCenterDbContext.Application.FindAsync(authenticatedUser.LoginApplication);
            if (app is null) return JSONResult.ResponseError("认证失效");

            string? passwordHash = null;
            var destination = (request.Type == "Email" ? request.Email : request.Phone)?.Trim() ?? "";
            if (request.Type == "Password")
            {
                var policy = await PasswordPolicy.SettingsAsync(_authCenterDbContext, curUser.GroupId);
                try { passwordHash = AccountSecurity.HashPassword(request.NewPassword, policy.MinimumLength, curUser, policy.RequiredCharacters); }
                catch (ValidationException exception) { return JSONResult.ResponseError(exception.Message); }
            }
            else
            {
                var type = request.Type == "Email" ? "Email" : "SMS";
                if (string.IsNullOrWhiteSpace(destination)
                    || (type == "Email" ? !new EmailAddressAttribute().IsValid(destination) : !new PhoneAttribute().IsValid(destination)))
                    return JSONResult.ResponseError("联系方式格式错误");
                if (!app.ProviderItems.Any(provider => provider.Type == type))
                    return JSONResult.ResponseError("此应用未配置联系方式验证");
                var duplicate = type == "Email"
                    ? await _authCenterDbContext.User.AnyAsync(u => u.Id != curUser.Id && u.Email == destination)
                    : await _authCenterDbContext.User.AnyAsync(u => u.Id != curUser.Id && u.Phone == destination);
                if (duplicate) return JSONResult.ResponseError("此联系方式已被使用");
                var context = new VerificationCodeContext(HttpContext.Session.Id, type, destination,
                    request.Type == "Email" ? "ChangeEmail" : "ChangePhone", curUser.Id, app.Id, curUser.SecurityStamp);
                if (!await _verificationCodes.VerifyAsync(request.CodeId, context, request.Code))
                    return JSONResult.ResponseError("验证码错误或已失效");
            }

            var stamp = Guid.NewGuid().ToString("N");
            var now = DateTime.UtcNow;
            List<UserSession> sessions;
            await using (var transaction = await _authCenterDbContext.Database.BeginTransactionAsync())
            {
                // A conditional write prevents concurrent reuse of a recent-auth ticket even before cache removal.
                var query = _authCenterDbContext.User.Where(u => u.Id == curUser.Id && !u.IsForbidden && u.SecurityStamp == ticket.SecurityStamp);
                var affected = await query.ExecuteUpdateAsync(setter =>
                {
                    setter.SetProperty(u => u.SecurityStamp, stamp).SetProperty(u => u.UpdatedAt, now);
                    if (request.Type == "Password")
                    {
                        setter.SetProperty(u => u.Password, passwordHash).SetProperty(u => u.PasswordIsInitial, false);
                    }
                    else if (request.Type == "Email")
                    {
                        var changed = !string.Equals(curUser.Email, destination, StringComparison.Ordinal);
                        var preferred = changed && curUser.PreferredMfaType == "Email" ? "" : curUser.PreferredMfaType;
                        setter.SetProperty(u => u.Email, destination).SetProperty(u => u.EmailVerified, true)
                            .SetProperty(u => u.EnableEmailMfa, changed ? false : curUser.EnableEmailMfa)
                            .SetProperty(u => u.PreferredMfaType, preferred);
                    }
                    else
                    {
                        var changed = !string.Equals(curUser.Phone, destination, StringComparison.Ordinal);
                        var preferred = changed && curUser.PreferredMfaType is "SMS" or "Phone" ? "" : curUser.PreferredMfaType;
                        setter.SetProperty(u => u.Phone, destination).SetProperty(u => u.PhoneVerified, true)
                            .SetProperty(u => u.EnablePhoneMfa, changed ? false : curUser.EnablePhoneMfa)
                            .SetProperty(u => u.PreferredMfaType, preferred);
                    }
                });
                if (affected != 1) return JSONResult.ResponseError("认证失效，请重新登录");
                sessions = await _authCenterDbContext.UserSessions.Where(s => s.UserId == curUser.Id).AsNoTracking().ToListAsync();
                await _authCenterDbContext.UserSessions.Where(s => s.UserId == curUser.Id).ExecuteDeleteAsync();
                await transaction.CommitAsync();
            }
            await _cache.RemoveAsync(ticketKey);
            await RemoveSessionCachesAsync(sessions);
            return JSONResult.ResponseOk(new { requireReLogin = true },
                request.Type == "Password" ? "密码已修改，请重新登录" : "联系方式已修改，请重新登录");
        }

        [HttpPost("updateAvatar", Name = "UpdateAvatar")]
        [Authorize(Roles = "admin,user")]
        public async Task<JSONResult> UpdateAvatar()
        {
            var avatarFile = Request.Form.Files.FirstOrDefault();
            if (avatarFile is null)
            {
                return JSONResult.ResponseError("未携带文件");
            }

            if (avatarFile.Length > 1024 * 1024 * 2)
            {
                return JSONResult.ResponseError("图片过大");
            }

            if (HttpContext.Items["user"] is not User user)
            {
                return JSONResult.ResponseError("服务器错误");
            }

            var app = await _authCenterDbContext.Application.FindAsync(user.LoginApplication);
            if (app == null)
            {
                return JSONResult.ResponseError("无此应用");
            }

            var storageProviderItem = app.ProviderItems.Where(pItem => pItem.Type == "Storage").FirstOrDefault();
            if (storageProviderItem == null)
            {
                return JSONResult.ResponseError("无存储提供商");
            }

            var dbStorageProvider = await _authCenterDbContext.Provider.FindAsync(storageProviderItem.ProviderId);
            if (dbStorageProvider == null)
            {
                return JSONResult.ResponseError("无存储提供商");
            }

            var baseDir = _configuration["baseDir"] ?? "upload";
            var storageProvider = IStorageProvider.GetStorageProvider(dbStorageProvider, baseDir);

            using var bitMap = SKBitmap.Decode(avatarFile.OpenReadStream());
            using var image = SKImage.FromBitmap(bitMap.Resize(new SKSizeI(128, 128), SKSamplingOptions.Default));
            using var data = image.Encode(SKEncodedImageFormat.Webp, 75);
            Stream savedFile = data.AsStream();

            var fileInfo = await storageProvider.AddFile(savedFile, "", "webp");

            var uploadFile = new UploadFile
            {
                Filename = fileInfo.Name,
                Filepath = fileInfo.Path,
                Extension = "webp",
                ProviderId = dbStorageProvider.Id,
            };

            _authCenterDbContext.Add(uploadFile);
            await _authCenterDbContext.SaveChangesAsync();

            var affected = await _authCenterDbContext.User
                .Where(u => u.Id == User.Identity!.Name)
                .ExecuteUpdateAsync(u => u.SetProperty(u => u.Avatar, fileInfo.Path));

            if (affected == 0)
            {
                return JSONResult.ResponseError("更新失败");
            }

            return JSONResult.ResponseOk();
        }

        [HttpPost("unBindThirdPart", Name = "UnBindThirdPart")]
        [Authorize(Roles = "admin,user")]
        public async Task<JSONResult> UnBindThirdPart(UnbindThirdPartyRequest request)
        {
            if (!AccountSecurity.CanUpdate(User, request.UserId)) return JSONResult.ResponseError("无权操作");
            List<UserSession> sessions;
            await using (var transaction = await _authCenterDbContext.Database.BeginTransactionAsync())
            {
                var stamp = Guid.NewGuid().ToString("N");
                var affected = await EditableUsers.Where(u => u.Id == request.UserId)
                    .ExecuteUpdateAsync(setter => setter.SetProperty(u => u.SecurityStamp, stamp).SetProperty(u => u.UpdatedAt, DateTime.UtcNow));
                if (affected != 1) return JSONResult.ResponseError("用户无效");
                var deleted = await _authCenterDbContext.UserThirdpartInfos
                    .Where(binding => binding.ProviderName == request.ProviderName && binding.UserId == request.UserId).ExecuteDeleteAsync();
                if (deleted != 1) return JSONResult.ResponseError("删除失败");
                sessions = await _authCenterDbContext.UserSessions.Where(s => s.UserId == request.UserId).AsNoTracking().ToListAsync();
                await _authCenterDbContext.UserSessions.Where(s => s.UserId == request.UserId).ExecuteDeleteAsync();
                await transaction.CommitAsync();
            }
            await RemoveSessionCachesAsync(sessions);
            return request.UserId == User.Identity?.Name
                ? JSONResult.ResponseOk(new { requireReLogin = true }, "绑定已移除，请重新登录")
                : JSONResult.ResponseOk();
        }

        [HttpDelete(Name = "DeleteUser")]
        [Authorize(Roles = "admin")]
        public async Task<JSONResult> Delete(string id)
        {
            if (id == "admin") return JSONResult.ResponseError("无法删除主管理，请尝试禁用功能");
            List<UserSession> sessions;
            await using (var transaction = await _authCenterDbContext.Database.BeginTransactionAsync())
            {
                // Lock the account row before deleting children. Enrollment/binding writers lock/check this same row.
                var revokedStamp = Guid.NewGuid().ToString("N");
                var locked = await Scope.Users(_authCenterDbContext).Where(u => u.Id == id)
                    .ExecuteUpdateAsync(setter => setter.SetProperty(u => u.SecurityStamp, revokedStamp));
                if (locked != 1) return JSONResult.ResponseError("无此用户");
                sessions = await _authCenterDbContext.UserSessions.Where(s => s.UserId == id).AsNoTracking().ToListAsync();
                await _authCenterDbContext.UserSessions.Where(s => s.UserId == id).ExecuteDeleteAsync();
                await _authCenterDbContext.WebAuthnCredential.Where(credential => credential.UserId == id).ExecuteDeleteAsync();
                await _authCenterDbContext.UserThirdpartInfos.Where(binding => binding.UserId == id).ExecuteDeleteAsync();
                if (await _authCenterDbContext.User.Where(u => u.Id == id).ExecuteDeleteAsync() != 1)
                    return JSONResult.ResponseError("删除失败");
                await transaction.CommitAsync();
            }
            // Leftover cache entries cannot authenticate a recreated ID: its SecurityStamp is newly generated.
            await RemoveSessionCachesAsync(sessions);
            return JSONResult.ResponseOk("成功");
        }

        private async Task RemoveSessionCachesAsync(IEnumerable<UserSession> sessions)
        {
            foreach (var session in sessions)
            {
                var keys = new HashSet<string>(StringComparer.Ordinal)
                {
                    $"Login:Auth:{session.SessionId}",
                    $"Login:OAuth:Token:{session.SessionId}",
                    $"Login:OAuth:Code:{session.SessionId}",
                };
                if (!string.IsNullOrEmpty(session.LoginToken)) keys.Add($"Login:Auth:{session.LoginToken}");
                foreach (var key in keys)
                {
                    try { await _cache.RemoveAsync(key); }
                    catch (Exception exception)
                    {
                        // The DB generation check is authoritative even when Redis revocation is unavailable.
                        _logger.LogWarning(exception, "清理用户 {UserId} 的旧会话缓存失败，凭证世代检查仍会拒绝旧凭证", session.UserId);
                    }
                }
            }
        }

        [HttpGet("myInfo", Name = "GetMyInfo")]
        [Authorize(Roles = "admin,user")]
        public async Task<JSONResult> GetMyInfo()
        {
            if (string.IsNullOrEmpty(User.Identity?.Name))
            {
                Response.StatusCode = 401;
                return JSONResult.ResponseError("用户信息无效");
            }
            var user = await _authCenterDbContext.User.AsNoTracking().Include(u => u.Group)
                .FirstOrDefaultAsync(u => u.Id == User.Identity.Name);
            if (user is null || user.IsForbidden)
            {
                Response.StatusCode = 401;
                return JSONResult.ResponseError("用户无效");
            }
            user.LoginApplication = (HttpContext.Items["user"] as User)?.LoginApplication ?? 0;
            var roles = await AccountSecurity.EffectiveRolesAsync(_authCenterDbContext, user);
            return JSONResult.ResponseOk(UserProfileResponse.FromUser(user, roles));
        }

        [HttpGet("myThirdPartBind", Name = "GetMyThirdPartBind")]
        [Authorize(Roles = "admin,user")]
        public async Task<JSONResult> GetMyThirdPartBind()
        {
            if (User.Identity == null)
            {
                Response.StatusCode = 401;
                return JSONResult.ResponseError("用户信息无效");
            }

            var thirdPartBind = await _authCenterDbContext.UserThirdpartInfos.Where(uti => uti.UserId == User.Identity.Name).AsNoTracking().ToListAsync();
            return JSONResult.ResponseOk(thirdPartBind);
        }

        [HttpGet("info", Name = "user-info")]
        [Authorize(Roles = "admin,user")]
        public JSONResult Info()
        {
            if (User.Identity == null)
            {
                Response.StatusCode = 401;
                return JSONResult.ResponseError("用户信息无效");
            }
            var user = HttpContext.Items["user"] as User;
            var application = _authCenterDbContext.Application.Find(user!.LoginApplication);
            if (application == null)
            {
                Response.StatusCode = 401;
                return JSONResult.ResponseError("用户信息无效");
            }

            var appProviderItems = (from pItem in application.ProviderItems where pItem.Type == "Captcha" || pItem.Type == "Auth" || pItem.Type == "SMS" select pItem.ProviderId).ToList();
            if (appProviderItems.Any())
            {
                application.Providers = [.. _authCenterDbContext.Provider.Where(p => appProviderItems.Contains(p.Id)).Select(p => new Provider{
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
                })];
            }

            // A menu hint only. Never contact the optional process on the login path.
            bool? paymentEnabled = null;
            if (Scope.IsPlatform && PaymentModule.Endpoint(_configuration) != null)
            {
                if (PaymentModule.Latest(_authCenterDbContext).Select(c => c.Enabled).FirstOrDefault()) paymentEnabled = true;
            }
            return JSONResult.ResponseOk(new
            {
                paymentEnabled,
                realName = user.Name,
                roles = Scope.ConsoleRoles,
                managementGroupId = Scope.ManagementGroupId,
                userId = user.Id,
                username = user.Name,
                id = user.Id,
                avatar = user.Avatar,
                loginApplication = application.GetMaskedApplicationObj()
            });
        }

        [HttpGet("userinfo", Name = "token-userinfo")]
        [EnableCors(OidcCorsPolicyProvider.UserInfo)]
        [Authorize(AuthenticationSchemes = BearerAuthorizationHandler.BearerSchemeName, Roles = "admin,user")]
        public IActionResult UserInfo()
        {
            var user = HttpContext.Items["user"] as User;
            if (user == null)
            {
                Response.Headers.Append("WWW-Authenticate", "Bearer error=\"user not found\", error_description=\"User not found\"");
                return Unauthorized();
            }

            var claims = UserInfoScopeRules.Claims(user, HttpContext.Items["scope"]);
            if (claims is null)
            {
                Response.Headers.Append("WWW-Authenticate", "Bearer error=\"insufficient_scope\", scope=\"openid\"");
                return StatusCode(StatusCodes.Status403Forbidden, new { error = "insufficient_scope" });
            }
            return Json(claims);
        }
    }
}
