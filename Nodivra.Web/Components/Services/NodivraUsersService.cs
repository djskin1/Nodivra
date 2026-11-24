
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

    // ==================================================
    // GET ALL USERS
    // GET /api/security/users
    //
    // Bestaande werkende code behouden.
    // ==================================================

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

    // ==================================================
    // UPDATE LOCAL USER
    // PUT /api/security/users/{id}
    //
    // Wijzigt:
    // - Email
    // - FirstName
    // - LastName
    //
    // Gebruikersnaam, rol en wachtwoord blijven
    // ongewijzigd.
    // ==================================================

    public async Task UpdateLocalUserAsync(
        Guid userId,
        UpdateLocalUserRequest request,
        CancellationToken cancellationToken = default)
    {
        if (userId == Guid.Empty)
        {
            throw new ArgumentException(
                "A valid user ID is required.",
                nameof(userId));
        }

        ArgumentNullException.ThrowIfNull(request);

        using var client = await _api.CreateAsync();

        using var response = await client.PutAsJsonAsync(
            $"api/security/users/{userId:D}",
            request,
            cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning(
                "Updating NODIVRA user {UserId} failed: HTTP {StatusCode}",
                userId,
                (int)response.StatusCode);

            response.EnsureSuccessStatusCode();
        }

        _logger.LogInformation(
            "NODIVRA user {UserId} updated successfully.",
            userId);
    }

    // ==================================================
    // DELETE LOCAL USER
    // DELETE /api/security/users/{id}
    //
    // De API beslist of verwijderen is toegestaan.
    // Eigen account, Administrator en M365
    // moeten server-side worden beschermd.
    // ==================================================

    public async Task DeleteLocalUserAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        if (userId == Guid.Empty)
        {
            throw new ArgumentException(
                "A valid user ID is required.",
                nameof(userId));
        }

        using var client = await _api.CreateAsync();

        using var response = await client.DeleteAsync(
            $"api/security/users/{userId:D}",
            cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            _logger.LogWarning(
                "Deleting NODIVRA user {UserId} failed: HTTP {StatusCode}",
                userId,
                (int)response.StatusCode);

            response.EnsureSuccessStatusCode();
        }

        _logger.LogInformation(
            "NODIVRA user {UserId} deleted successfully.",
            userId);
    }
}
