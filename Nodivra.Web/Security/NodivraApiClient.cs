
using System.Net.Http.Headers;
using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;

namespace Nodivra.Web.Security;

public sealed class NodivraApiClient
{
    private readonly IHttpClientFactory _factory;

    private readonly AuthenticationStateProvider
        _authentication;

    private readonly NodivraJwtTokenIssuer _tokenIssuer;

    public NodivraApiClient(
        IHttpClientFactory factory,
        AuthenticationStateProvider authentication,
        NodivraJwtTokenIssuer tokenIssuer)
    {
        _factory = factory;
        _authentication = authentication;
        _tokenIssuer = tokenIssuer;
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

        var serializedToken =
            _tokenIssuer.CreateToken(id);

        var client =
            _factory.CreateClient("NodivraApi");

        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(
                "Bearer",
                serializedToken);

        return client;
    }
}
