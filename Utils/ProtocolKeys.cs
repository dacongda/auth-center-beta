using AuthCenter.Models;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthCenter.Utils;

/// <summary>A single key-id contract for signing and the public JWKS endpoint.</summary>
public static class ProtocolKeys
{
    public static string GetKeyId(X509Certificate2 certificate) => certificate.Thumbprint;

    public static SecurityKey CreateSigningKey(Cert cert)
    {
        var certificate = cert.ToX509Certificate2();
        return cert.CryptoAlgorithm switch
        {
            "RS" => new X509SecurityKey(certificate) { KeyId = GetKeyId(certificate) },
            "ES" => new ECDsaSecurityKey(certificate.GetECDsaPrivateKey()
                ?? throw new CryptographicException("EC signing key is missing")) { KeyId = GetKeyId(certificate) },
            _ => throw new CryptographicException("Unsupported signing key")
        };
    }

    public static SecurityKey CreatePublicKey(Cert cert)
    {
        var certificate = cert.ToPulibcX509Certificate2();
        return cert.CryptoAlgorithm switch
        {
            "RS" => new X509SecurityKey(certificate) { KeyId = GetKeyId(certificate) },
            "ES" => new ECDsaSecurityKey(certificate.GetECDsaPublicKey()
                ?? throw new CryptographicException("EC public key is missing")) { KeyId = GetKeyId(certificate) },
            _ => throw new CryptographicException("Unsupported signing key")
        };
    }

    /// <summary>Only load the public certificate and explicitly allow-list public JWK parameters.</summary>
    public static Dictionary<string, string> CreatePublicJwk(Cert cert)
    {
        using var certificate = cert.ToPulibcX509Certificate2();
        var jwk = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["kid"] = GetKeyId(certificate),
            ["use"] = "sig",
            ["alg"] = $"{cert.CryptoAlgorithm}{cert.CryptoSHASize}"
        };

        if (cert.CryptoAlgorithm == "RS")
        {
            using var rsa = certificate.GetRSAPublicKey()
                ?? throw new CryptographicException("RSA public key is missing");
            var parameters = rsa.ExportParameters(false);
            jwk["kty"] = "RSA";
            jwk["n"] = Base64UrlEncoder.Encode(parameters.Modulus!);
            jwk["e"] = Base64UrlEncoder.Encode(parameters.Exponent!);
        }
        else if (cert.CryptoAlgorithm == "ES")
        {
            using var ec = certificate.GetECDsaPublicKey()
                ?? throw new CryptographicException("EC public key is missing");
            var parameters = ec.ExportParameters(false);
            jwk["kty"] = "EC";
            jwk["crv"] = parameters.Curve.Oid.Value switch
            {
                "1.2.840.10045.3.1.7" => "P-256",
                "1.3.132.0.34" => "P-384",
                "1.3.132.0.35" => "P-521",
                _ => throw new CryptographicException("Unsupported EC curve")
            };
            jwk["x"] = Base64UrlEncoder.Encode(parameters.Q.X!);
            jwk["y"] = Base64UrlEncoder.Encode(parameters.Q.Y!);
        }
        else
        {
            throw new CryptographicException("Unsupported signing key");
        }

        return jwk;
    }
}
