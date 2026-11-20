
using System.Net;
using System.Net.Http.Json;
using Nodivra.Shared.Users;
using Nodivra.Web.Security;

namespace Nodivra.Web.Services;

public sealed class NodivraUsersService
{
    private readonly NodivraApiClient _api;
    private readonly ILogger<NodivraUsersService> _logger;

    public NodivraUsersService(
        NodivraApiClient api,
        ILogger<NodivraUsersService> logger)
    {
        _api = api;
        _logger = logger;
    }

    /// <summary>
    /// Haalt uitsluitend gebruikersgegevens op
    /// die de beveiligde API beschikbaar stelt.
    /// </summary>
    public async Task<IReadOnlyList<UserDirectoryItemDto>>
        GetUsersAsync(
            CancellationToken cancellationToken = default)
    {
        using var client = await _api.CreateAsync();

        using var response = await client.GetAsync(
            "api/security/users",
            cancellationToken);

        if (response.StatusCode ==
            HttpStatusCode.Unauthorized)
        {
            throw new UnauthorizedAccessException(
                "NODIVRA API: authentication required.");
        }

        if (response.StatusCode ==
            HttpStatusCode.Forbidden)
        {
            throw new UnauthorizedAccessException(
                "NODIVRA API: insufficient permissions.");
        }

        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning(
                "Loading NODIVRA users failed: HTTP {StatusCode}",
                (int)response.StatusCode);

            response.EnsureSuccessStatusCode();
        }

        var users = await response.Content
            .ReadFromJsonAsync<List<UserDirectoryItemDto>>(
                cancellationToken: cancellationToken);

        return users ?? [];
    }
}
