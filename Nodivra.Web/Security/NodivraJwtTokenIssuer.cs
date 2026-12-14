using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Web.Security;

public sealed class NodivraJwtTokenIssuer
{
    private readonly NodivraPqcJwtKeyStore? _pqcKeyStore;

    private readonly SigningCredentials?
        _symmetricCredentials;

    public NodivraJwtTokenIssuer(
        NodivraPqcJwtKeyStore? pqcKeyStore,
        SigningCredentials? symmetricCredentials)
    {
        _pqcKeyStore = pqcKeyStore;
        _symmetricCredentials = symmetricCredentials;
    }

    public string CreateToken(Guid userId)
    {
        if (userId == Guid.Empty)
            throw new UnauthorizedAccessException();

        if (_pqcKeyStore is not null)
        {
            return _pqcKeyStore.Sign(
                credentials =>
                    CreateJwt(userId, credentials));
        }

        if (_symmetricCredentials is null)
        {
            throw new InvalidOperationException(
                "NODIVRA | JWT signing credentials missing.");
        }

        return CreateJwt(
            userId,
            _symmetricCredentials);
    }

    private static string CreateJwt(
        Guid userId,
        SigningCredentials credentials)
    {
        var now = DateTime.UtcNow;

        var token = new JwtSecurityToken(
            issuer: NodivraCryptoPolicy.JwtIssuer,

            audience: NodivraCryptoPolicy.JwtAudience,

            claims:
            [
                new Claim(
                    JwtRegisteredClaimNames.Sub,
                    userId.ToString("D"))
            ],

            notBefore: now,

            expires: now.Add(
                NodivraCryptoPolicy.JwtLifetime),

            signingCredentials: credentials);

        return new JwtSecurityTokenHandler()
            .WriteToken(token);
    }
}