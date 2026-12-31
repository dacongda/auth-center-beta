using AuthCenter.Data;
using AuthCenter.Models;
using AuthCenter.Services;
using AuthCenter.Utils;
using AuthCenter.ViewModels;
using AuthCenter.ViewModels.Request;
using Fido2NetLib;
using Fido2NetLib.Exceptions;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using System.Text;
using System.Text.Json;
using StackExchange.Redis;

namespace AuthCenter.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    [Authorize(Roles = "admin,user")]
    public class Fido2Controller(AuthCenterDbContext authCenterDbContext, IDistributedCache cache, IConfiguration configuration, ILogger<Fido2Controller> logger, IWebHostEnvironment env, IDatabase redis) : Controller
    {
        private readonly AuthCenterDbContext _authCenterDbContext = authCenterDbContext;
        private readonly IDistributedCache _cache = cache;
        private readonly ILogger<Fido2Controller> _logger = logger;
        private readonly IConfiguration _configuration = configuration;
        private readonly IWebHostEnvironment _environment = env;
        // Microsoft Password Manager (Windows/Edge) currently returns a valid assertion whose
        // authenticator data has the UP/BE/BS flags but not UV, even though Windows Hello asked
        // the user to verify. Keep requiring UV for every other authenticator and ceremony.
        private static readonly Guid MicrosoftPasswordManagerAaGuid = Guid.Parse("d3452668-01fd-4c12-926c-83a4204853aa");
        private sealed record PasskeyRequestState(string Options, string SessionId, string UserId = "", string SecurityStamp = "");
        private PasskeyRequestState? ReadState(string? value)
        {
            try { return value is null ? null : JsonSerializer.Deserialize<PasskeyRequestState>(value); }
            catch (JsonException) { return null; }
        }

        private Fido2 GetFido2()
        {
            var requestUrl = ControllerUtils.GetFrontUrl(_configuration, Request);
            var origins = new HashSet<string>() { requestUrl };
            if (_environment.IsDevelopment())
            {
                // add localhost to environment if app running at dev mode
                origins.Add("http://localhost:5195");
            }

            var config = new Fido2Configuration
            {
                RPID = new Uri(requestUrl).Host,
                RPName = _configuration.GetSection("ServerStrings")["ServerName"] ?? "AuthCenter",
                Origins = origins,
                TimestampDriftTolerance = 300000,
            };
            return new Fido2(config);
        }

        [HttpGet("getUserCredentials", Name = "GetUserCedentials")]
        public async Task<JSONResult> GetUserCredentials()
        {
            var creds = await _authCenterDbContext.WebAuthnCredential.Where(c => c.UserId == User.Identity!.Name).Select(c => new { c.Name, c.Id }).ToListAsync();
            return JSONResult.ResponseOk(creds);
        }

        [HttpGet("createOptions", Name = "GetFido2CreateOptions")]
        public JSONResult GetCreateOptions()
        {
            var dbUser = HttpContext.Items["user"] as User;

            var existingKeys = _authCenterDbContext.WebAuthnCredential.Where(c => c.UserId == User.Identity!.Name).ToList();

            var fido2 = GetFido2();

            var authenticatiorSelection = new AuthenticatorSelection
            {
                ResidentKey = ResidentKeyRequirement.Preferred,
                UserVerification = UserVerificationRequirement.Required,
            };

            var exts = new AuthenticationExtensionsClientInputs()
            {
                Extensions = true,
                UserVerificationMethod = true,
                CredProps = true,
            };

            var user = new Fido2User
            {
                DisplayName = dbUser!.Name,
                Name = dbUser.Id,
                Id = Encoding.UTF8.GetBytes(dbUser.Id),
            };

            var options = fido2.RequestNewCredential(new RequestNewCredentialParams
            {
                User = user,
                ExcludeCredentials = [.. (from key in existingKeys select key.Descriptor)],
                Extensions = exts,
                AuthenticatorSelection = authenticatiorSelection,
                AttestationPreference = AttestationConveyancePreference.None
            });

            var optionId = "WebAuthn:Options:" + Guid.NewGuid().ToString("N");
            _cache.SetString(optionId, JsonSerializer.Serialize(new PasskeyRequestState(options.ToJson(), HttpContext.Session.Id, dbUser!.Id, dbUser.SecurityStamp)), new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(2),
            });

            return JSONResult.ResponseOk(new
            {
                options,
                optionId,
            });
        }

        [HttpPost("createCredential", Name = "CreateCredential")]
        async public Task<JSONResult> CreateCredential(WebAuthnRequest<AuthenticatorAttestationRawResponse> attestationResponse)
        {
            if (!attestationResponse.CacheOptionId.StartsWith("WebAuthn:Options:", StringComparison.Ordinal)) return JSONResult.ResponseError("无此请求");
            var state = ReadState(await AtomicCache.ConsumeStringAsync(redis, attestationResponse.CacheOptionId));
            var currentUser = HttpContext.Items["user"] as User;
            if (state is null || currentUser is null || state.SessionId != HttpContext.Session.Id
                || state.UserId != currentUser.Id || state.SecurityStamp != currentUser.SecurityStamp)
                return JSONResult.ResponseError("请求已失效");
            var option = CredentialCreateOptions.FromJson(state.Options);
            if (option == null)
            {
                return JSONResult.ResponseError("无此请求");
            }

            var fido2 = GetFido2();
            RegisteredPublicKeyCredential credential;
            try
            {
                credential = await fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
                {
                    AttestationResponse = attestationResponse.RequestValue,
                    OriginalOptions = option,
                    IsCredentialIdUniqueToUserCallback = IsCredentialUniqueToUser
                });
            }
            catch (Fido2VerificationException exception)
            {
                _logger.LogWarning(exception, "Passkey registration verification failed for user {UserId} with code {Code}.", currentUser.Id, exception.Code);
                return JSONResult.ResponseError(PasskeyVerificationFailureMessage);
            }

            var storedCred = new WebAuthnCredential()
            {
                Id = Convert.ToBase64String(credential.Id),
                Name = Guid.NewGuid().ToString("N"),
                PublicKey = credential.PublicKey,
                UserId = User.Identity!.Name!,
                Transports = credential.Transports,
                IsBackedUp = credential.IsBackedUp,
                IsBackupEligible = credential.IsBackupEligible,
                AttestationObject = credential.AttestationObject,
                AttestationClientDataJson = credential.AttestationClientDataJson,
                RegDate = DateTime.UtcNow,
                AaGuid = credential.AaGuid,
                SignCount = credential.SignCount,
            };

            await using var transaction = await _authCenterDbContext.Database.BeginTransactionAsync();
            var locked = await _authCenterDbContext.User.Where(u => u.Id == currentUser.Id && u.SecurityStamp == state.SecurityStamp && !u.IsForbidden)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.SecurityStamp, state.SecurityStamp));
            if (locked != 1) return JSONResult.ResponseError("用户状态已变化");
            _ = await _authCenterDbContext.WebAuthnCredential.AddAsync(storedCred);
            _ = await _authCenterDbContext.SaveChangesAsync();
            await transaction.CommitAsync();

            return JSONResult.ResponseOk(storedCred);
        }

        private const string PasskeyVerificationFailureMessage = "通行密钥验证失败，请重试或改用其他验证方式";

        private static MakeAssertionParams CreateAssertionParams(WebAuthnRequest<AuthenticatorAssertionRawResponse> clientResponse,
            AssertionOptions options, WebAuthnCredential credential, User user) => new()
        {
            AssertionResponse = clientResponse.RequestValue,
            OriginalOptions = options,
            StoredPublicKey = credential.PublicKey,
            StoredSignatureCounter = credential.SignCount,
            IsUserHandleOwnerOfCredentialIdCallback = (args, _) =>
                Task.FromResult(args.UserHandle is null || args.UserHandle.Length == 0
                    || args.UserHandle.SequenceEqual(Encoding.UTF8.GetBytes(user.Id))),
        };

        private async Task<bool> IsCredentialUniqueToUser(IsCredentialIdUniqueToUserParams args, CancellationToken cancellationToken)
        {
            var base64Id = Convert.ToBase64String(args.CredentialId);
            var count = await _authCenterDbContext.WebAuthnCredential.Where(c => c.Id == base64Id).CountAsync(cancellationToken: cancellationToken);
            return count == 0;
        }

        [HttpGet("getAssertionOptions", Name = "GetAssertion")]
        [AllowAnonymous]
        public async Task<JSONResult> GetAssertionOptions(string? id, bool allowAlias = false)
        {
            var existingCredentials = new List<PublicKeyCredentialDescriptor>();
            User? owner = null;
            if (!string.IsNullOrWhiteSpace(id))
            {
                // Login hints may be aliases. Account verification still uses an exact ID, and the
                // challenge and the assertion below are always bound to the resolved subject ID.
                var users = _authCenterDbContext.User.AsNoTracking();
                owner = allowAlias
                    ? UserLookupRules.UniqueAlias(await users.Where(UserLookupRules.ByAlias(id)).Take(2).ToListAsync())
                    : await users.FirstOrDefaultAsync(UserLookupRules.ById(id));
                if (owner is null || owner.IsForbidden) return JSONResult.ResponseError("用户不可用");
                var creds = await _authCenterDbContext.WebAuthnCredential.AsNoTracking().Where(c => c.UserId == owner.Id).ToListAsync();
                existingCredentials = (from cred in creds select cred.Descriptor).ToList();
            }

            var exts = new AuthenticationExtensionsClientInputs()
            {
                Extensions = true,
                UserVerificationMethod = true,
            };

            var fido2 = GetFido2();

            var options = fido2.GetAssertionOptions(new GetAssertionOptionsParams
            {
                AllowedCredentials = existingCredentials,
                UserVerification = UserVerificationRequirement.Required,
                Extensions = exts
            });

            var optionId = "WebAuthn:Assertion:" + Guid.NewGuid().ToString("N");
            await _cache.SetStringAsync(optionId, JsonSerializer.Serialize(new PasskeyRequestState(options.ToJson(), HttpContext.Session.Id, owner?.Id ?? "", owner?.SecurityStamp ?? "")), new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(2),
            });

            return JSONResult.ResponseOk(new
            {
                options,
                optionId
            });
        }

        [HttpPost("createAssertion", Name = "CreateAssertion")]
        [AllowAnonymous]
        public async Task<JSONResult> CreateAssertion([FromBody] WebAuthnRequest<AuthenticatorAssertionRawResponse> clientResponse, CancellationToken cancellationToken)
        {
            if (!clientResponse.CacheOptionId.StartsWith("WebAuthn:Assertion:", StringComparison.Ordinal)
                || clientResponse.AuthType is not (null or "" or "login" or "verify")) return JSONResult.ResponseError("请求类型错误");
            var state = ReadState(await AtomicCache.ConsumeStringAsync(redis, clientResponse.CacheOptionId));
            if (state is null || state.SessionId != HttpContext.Session.Id) return JSONResult.ResponseError("请求已失效");
            var fido2 = GetFido2();
            var options = AssertionOptions.FromJson(state.Options);
            var credtId = Convert.ToBase64String(clientResponse.RequestValue.RawId);

            var cred = await _authCenterDbContext.WebAuthnCredential.FirstOrDefaultAsync(k => k.Id == credtId, cancellationToken);
            if (cred is null)
            {
                return JSONResult.ResponseError("无此证书");
            }

            var user = await _authCenterDbContext.User.AsNoTracking().Include(u => u.Group)
                .FirstOrDefaultAsync(u => u.Id == cred.UserId && !u.IsForbidden, cancellationToken);
            if (user is null || (state.UserId.Length > 0 && (state.UserId != user.Id || state.SecurityStamp != user.SecurityStamp)))
                return JSONResult.ResponseError("用户或凭证不可用");
            HttpContext.Features.Get<OperationAudit>()?.Identify(user);
            VerifyAssertionResult res;
            try
            {
                res = await fido2.MakeAssertionAsync(CreateAssertionParams(clientResponse, options, cred, user), cancellationToken);
            }
            catch (Fido2VerificationException exception) when (
                exception.Code == Fido2ErrorCode.UserVerificationRequirementNotMet
                && clientResponse.AuthType is null or "" or "login"
                && cred.AaGuid == MicrosoftPasswordManagerAaGuid)
            {
                // Compatibility for the current Microsoft Password Manager (Windows/Edge) bug:
                // the platform performed Windows Hello verification but cleared the UV flag.
                // The credential was registered with UV required; only the login ceremony is relaxed.
                _logger.LogWarning(exception, "Accepting Microsoft Password Manager login assertion without UV flag for user {UserId}.", user.Id);
                options.UserVerification = UserVerificationRequirement.Preferred;
                try
                {
                    res = await fido2.MakeAssertionAsync(CreateAssertionParams(clientResponse, options, cred, user), cancellationToken);
                }
                catch (Fido2VerificationException retryException)
                {
                    _logger.LogWarning(retryException, "Passkey assertion verification failed for user {UserId} with code {Code}.", user.Id, retryException.Code);
                    return JSONResult.ResponseError(PasskeyVerificationFailureMessage);
                }
            }
            catch (Fido2VerificationException exception)
            {
                _logger.LogWarning(exception, "Passkey assertion verification failed for user {UserId} with code {Code}.", user.Id, exception.Code);
                return JSONResult.ResponseError(PasskeyVerificationFailureMessage);
            }

            var affected = await _authCenterDbContext.WebAuthnCredential.Where(c => c.Id == cred.Id && c.SignCount == cred.SignCount)
                .ExecuteUpdateAsync(s => s.SetProperty(c => c.SignCount, res.SignCount), cancellationToken);
            if (affected != 1) return JSONResult.ResponseError("凭证状态已变化，请重新验证");
            var cachePrefix = clientResponse.AuthType == "verify" ? "WebAuthn:verify:" : "WebAuthn:login:";
            var webAuthLoginId = Guid.NewGuid().ToString("N");
            await _cache.SetStringAsync(cachePrefix + webAuthLoginId, JsonSerializer.Serialize(new CachedUser
            { Id = user.Id, SecurityStamp = user.SecurityStamp, SessionId = HttpContext.Session.Id }), new DistributedCacheEntryOptions
            {
                AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(2),
            }, token: cancellationToken);

            return JSONResult.ResponseOk(new
            {
                res,
                webAuthLoginId,
            });
        }

        [HttpPut("updateCredName", Name = "UpdateCredName")]
        public async Task<JSONResult> UpdateCredName(WebAuthnCredential webAuthnCredential)
        {
            var cred = await _authCenterDbContext.WebAuthnCredential.Where(c => c.Id == webAuthnCredential.Id && c.UserId == User.Identity!.Name).FirstOrDefaultAsync();
            if (cred == null)
            {
                return JSONResult.ResponseError("无此证书");
            }

            cred.Name = webAuthnCredential.Name;
            _authCenterDbContext.Update(cred);
            _authCenterDbContext.SaveChanges();

            return JSONResult.ResponseOk("修改成功");
        }

        [HttpDelete("deleteCred", Name = "DeleteCred")]
        public async Task<JSONResult> DeleteCred(string id)
        {
            var effected = await _authCenterDbContext.WebAuthnCredential.Where(c => c.Id == id && c.UserId == User.Identity!.Name).ExecuteDeleteAsync();
            if (effected != 1)
            {
                return JSONResult.ResponseError("无此证书");
            }

            return JSONResult.ResponseOk("删除成功");
        }
    }
}
