using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Web.Security;

public sealed class NodivraJwtTokenIssuer
{
    private readonly NodivraPqcJwtKeyStore _pqcKeyStore;

    public NodivraJwtTokenIssuer(
        NodivraPqcJwtKeyStore pqcKeyStore)
    {
        _pqcKeyStore = pqcKeyStore;
    }

    // ==================================================
    // POST-QUANTUM JWT ISSUANCE
    // ==================================================

    public string CreateToken(Guid userId)
    {
        if (userId == Guid.Empty)
        {
            throw new UnauthorizedAccessException();
        }

        return _pqcKeyStore.Sign(
            credentials =>
                CreateJwt(userId, credentials));
    }

    // ==================================================
    // CREATE SIGNED JWT
    // ==================================================

    private static string CreateJwt(
        Guid userId,
        SigningCredentials credentials)
    {
        if (!string.Equals(
                credentials.Algorithm,
                NodivraCryptoPolicy.PqcSignatureAlgorithm,
                StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "NODIVRA | Only ML-DSA-65 JWT signing " +
                "is permitted.");
        }

        var now = DateTime.UtcNow;

        var token = new JwtSecurityToken(
            issuer:
                NodivraCryptoPolicy.JwtIssuer,

            audience:
                NodivraCryptoPolicy.JwtAudience,

            claims:
            [
                new Claim(
                    JwtRegisteredClaimNames.Sub,
                    userId.ToString("D"))
            ],

            notBefore:
                now,

            expires:
                now.Add(
                    NodivraCryptoPolicy.JwtLifetime),

            signingCredentials:
                credentials);

        return new JwtSecurityTokenHandler()
            .WriteToken(token);
    }
}
