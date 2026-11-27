
using System.Net.Http.Json;
using Nodivra.Shared.Users;
using Nodivra.Web.Security;

namespace Nodivra.Web.Services;

public sealed class NodivraProfileService
{
    private readonly NodivraApiClient _api;

    public NodivraProfileService(
        NodivraApiClient api)
    {
        _api = api;
    }

    // ==================================================
    // GET CURRENT PROFILE
    // ==================================================

    public async Task<MyProfileDto> GetAsync(
        CancellationToken cancellationToken = default)
    {
        using var client = await _api.CreateAsync();

        using var response = await client.GetAsync(
            "api/profile",
            cancellationToken);

        response.EnsureSuccessStatusCode();

        return await response.Content
            .ReadFromJsonAsync<MyProfileDto>(
                cancellationToken: cancellationToken)
            ?? throw new InvalidOperationException(
                "The API returned an empty profile.");
    }

    // ==================================================
    // UPDATE OWN CONTACT DETAILS
    // ==================================================

    public async Task UpdateDetailsAsync(
        UpdateLocalUserRequest request,
        CancellationToken cancellationToken = default)
    {
        using var client = await _api.CreateAsync();

        using var response = await client.PutAsJsonAsync(
            "api/profile",
            request,
            cancellationToken);

        response.EnsureSuccessStatusCode();
    }

    // ==================================================
    // SAVE OWN PREFERRED LANGUAGE
    // ==================================================

    public async Task UpdateLanguageAsync(
        string language,
        CancellationToken cancellationToken = default)
    {
        using var client = await _api.CreateAsync();

        using var response = await client.PutAsJsonAsync(
            "api/profile/language",
            new UpdateMyLanguageRequest
            {
                Language = language
            },
            cancellationToken);

        response.EnsureSuccessStatusCode();
    }

    // ==================================================
    // Displayname
    // ==================================================

    public async Task UpdateDisplayNameModeAsync(
    string mode,
    CancellationToken cancellationToken = default)
    {
        using var client = await _api.CreateAsync();

        using var response = await client.PutAsJsonAsync(
            "api/profile/display-name",
            new UpdateDisplayNameModeRequest
            {
                Mode = mode
            },
            cancellationToken);

        response.EnsureSuccessStatusCode();
    }
}
