using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Headers;
using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.IdentityModel.Tokens;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Web.Security;

public sealed class NodivraApiClient
{
    private readonly IHttpClientFactory _factory;

    private readonly AuthenticationStateProvider
        _authentication;

    private readonly SigningCredentials
        _credentials;

    public NodivraApiClient(
        IHttpClientFactory factory,
        AuthenticationStateProvider authentication,
        SigningCredentials credentials)
    {
        _factory = factory;
        _authentication = authentication;
        _credentials = credentials;
    }

    public async Task<HttpClient> CreateAsync()
    {
        var state =
            await _authentication.GetAuthenticationStateAsync();

        var principal = state.User;

        if (principal.Identity?.IsAuthenticated != true)
            throw new UnauthorizedAccessException();

        var userId = principal.FindFirstValue(
            ClaimTypes.NameIdentifier);

        if (!Guid.TryParse(userId, out var id) ||
            id == Guid.Empty)
        {
            throw new UnauthorizedAccessException();
        }

        var now = DateTime.UtcNow;

        var token = new JwtSecurityToken(
            issuer: NodivraCryptoPolicy.JwtIssuer,
            audience: NodivraCryptoPolicy.JwtAudience,
            claims:
            [
                new Claim(
                    JwtRegisteredClaimNames.Sub,
                    userId!)
            ],
            notBefore: now,
            expires: now.Add(
                NodivraCryptoPolicy.JwtLifetime),
            signingCredentials: _credentials);

        var serializedToken =
            new JwtSecurityTokenHandler()
                .WriteToken(token);

        var client =
            _factory.CreateClient("NodivraApi");

        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(
                "Bearer",
                serializedToken);

        return client;
    }
}
