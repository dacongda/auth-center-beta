using AuthCenter.Models;
using Microsoft.Extensions.Caching.Distributed;
using StackExchange.Redis;

namespace AuthCenter.Providers.IdProvider
{
    public class UserInfo
    {
        public string Id { get; set; } = "";
        public string Name { get; set; } = "";
        public string PreferredName { get; set; } = "";
        public string Email { get; set; } = "";
        public string Phone { get; set; } = "";
    }

    public interface IIdProvider
    {
        public Task<UserInfo> getUserInfo(string code, string? state, string? tempId);

        public static IIdProvider GetIdProvider(Provider provider, string url, string redirectUri, string tempId, IDistributedCache cache, IDatabase? database = null)
        {
            if (provider.SubType == "OAuth2")
            {
                return new OAuth2(provider.ClientId ?? "", provider.ClientSecret ?? "", provider.TokenEndpoint ?? "",
                    provider.UserInfoEndpoint ?? "", provider.TokenType ?? "", redirectUri, provider.UserInfoMap!, cache);
            }
            else if (provider.SubType == "OIDC")
            {
                return new OIDC(provider.ClientId ?? "", provider.ClientSecret ?? "", provider.EnableSSL ?? false,
                    provider.TokenEndpoint ?? "", provider.UserInfoEndpoint!, provider.JwksEndpoint!,
                    provider.Body ?? "", provider.TokenType!, redirectUri, provider.UserInfoMap!, cache,
                    configurationEndpoint: provider.ConfigureUrl, database: database);
            }
            else if (provider.SubType == "SAML")
            {
                return new Saml(provider.Body ?? "", provider.UserInfoMap, redirectUri, cache);
            }
            else if (provider.SubType == "WeChat")
            {
                return new WeChat(provider.ClientId ?? "", provider.ClientSecret ?? "",
                    provider.TokenEndpoint ?? "", provider.UserInfoEndpoint ?? "",
                    provider.UserInfoMap, cache);
            }

            throw new NotImplementedException();
        }
    }
}
