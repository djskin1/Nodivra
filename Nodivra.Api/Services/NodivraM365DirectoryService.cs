
using System.Data;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Api.Services;

public sealed record M365DirectoryUserDto(
    Guid ObjectId,
    string UserName,
    string? Email,
    string? FirstName,
    string? LastName);

public sealed record M365PreviewDto(
    int Total,
    M365DirectoryUserDto[] Users);

public sealed record M365SyncDto(
    int Found,
    int Created,
    int Updated,
    DateTimeOffset SyncedUtc);

public sealed class NodivraM365DirectoryService
{
    private readonly NodivraM365SettingsService _settings;
    private readonly NodivraDbContext _db;
    private readonly NodivraAuditService _audit;
    private readonly HttpClient _http;

    public NodivraM365DirectoryService(
        NodivraM365SettingsService settings,
        NodivraDbContext db,
        NodivraAuditService audit,
        HttpClient http)
    {
        _settings = settings;
        _db = db;
        _audit = audit;
        _http = http;
    }

    // ==============================================
    // TEST CONNECTION
    // ==============================================

    public async Task<M365PreviewDto> PreviewAsync(
        CancellationToken cancellationToken)
    {
        var (_, users) = await LoadGraphUsersAsync(
            cancellationToken);

        return new M365PreviewDto(
            users.Count,
            users.Take(20).ToArray());
    }

    // ==============================================
    // MANUAL USER SYNCHRONIZATION
    // ==============================================

    public async Task<M365SyncDto> SynchronizeAsync(
        ClaimsPrincipal actor,
        string? ipAddress,
        CancellationToken cancellationToken)
    {
        // Fetch everything first.
        // A Graph failure must not cause partial SQL updates.

        var (tenantId, users) =
            await LoadGraphUsersAsync(cancellationToken);

        var syncedUtc = DateTimeOffset.UtcNow;

        var created = 0;
        var updated = 0;

        await using var transaction =
            await _db.Database.BeginTransactionAsync(
                IsolationLevel.Serializable,
                cancellationToken);

        foreach (var user in users)
        {
            // Existing users are updated only in the
            // separate M365 directory cache.

            var affected = await _db.Database
                .ExecuteSqlInterpolatedAsync(
                    $"""
                    UPDATE dbo.NodivraM365DirectoryUsers
                    SET
                        UserPrincipalName = {user.UserName},
                        Email = {user.Email},
                        FirstName = {user.FirstName},
                        LastName = {user.LastName},
                        LastSyncedUtc = {syncedUtc}
                    WHERE TenantId = {tenantId}
                      AND ObjectId = {user.ObjectId};
                    """,
                    cancellationToken);

            if (affected == 1)
            {
                updated++;
                continue;
            }

            await _db.Database.ExecuteSqlInterpolatedAsync(
                $"""
                INSERT INTO dbo.NodivraM365DirectoryUsers
                (
                    TenantId,
                    ObjectId,
                    UserPrincipalName,
                    Email,
                    FirstName,
                    LastName,
                    LastSyncedUtc
                )
                VALUES
                (
                    {tenantId},
                    {user.ObjectId},
                    {user.UserName},
                    {user.Email},
                    {user.FirstName},
                    {user.LastName},
                    {syncedUtc}
                );
                """,
                cancellationToken);

            created++;
        }

        var connectionUpdated =
    await _db.Database.ExecuteSqlInterpolatedAsync(
        $"""
        UPDATE dbo.NodivraM365Connections
        SET LastSyncUtc = {syncedUtc}
        WHERE Id = 1
          AND IsEnabled = 1
          AND TenantId = {tenantId};
        """,
        cancellationToken);

        if (connectionUpdated != 1)
        {
            throw new InvalidOperationException(
                "Microsoft 365 connection changed during synchronization.");
        }

        await _audit.WriteAsync(
            actor,
            "M365.UsersSynchronized",
            "Success",
            targetType: "Tenant",
            targetId: tenantId.ToString("D"),
            ipAddress: ipAddress,
            cancellationToken: cancellationToken);

        await transaction.CommitAsync(cancellationToken);

        return new M365SyncDto(
            users.Count,
            created,
            updated,
            syncedUtc);
    }

    // ==============================================
    // MICROSOFT GRAPH
    // ==============================================

    private async Task<(Guid TenantId,
        List<M365DirectoryUserDto> Users)>
        LoadGraphUsersAsync(
            CancellationToken cancellationToken)
    {
        var connection =
            await _settings.GetEnabledConnectionAsync(
                cancellationToken);

        if (connection is null)
        {
            throw new InvalidOperationException(
                "Microsoft 365 is not configured or disabled.");
        }

        // OAuth2 client credentials flow.

        var tokenUri = new Uri(
            "https://login.microsoftonline.com/" +
            connection.TenantId.ToString("D") +
            "/oauth2/v2.0/token");

        using var tokenRequest =
            new HttpRequestMessage(
                HttpMethod.Post,
                tokenUri);

        tokenRequest.Content = new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["client_id"] =
                    connection.ClientId.ToString("D"),

                ["client_secret"] =
                    connection.ClientSecret,

                ["grant_type"] =
                    "client_credentials",

                ["scope"] =
                    "https://graph.microsoft.com/.default"
            });

        using var tokenResponse =
            await _http.SendAsync(
                tokenRequest,
                cancellationToken);

        tokenResponse.EnsureSuccessStatusCode();

        await using var tokenStream =
            await tokenResponse.Content.ReadAsStreamAsync(
                cancellationToken);

        using var tokenJson =
            await JsonDocument.ParseAsync(
                tokenStream,
                cancellationToken:
                    cancellationToken);

        var token = tokenJson.RootElement
            .GetProperty("access_token")
            .GetString();

        if (string.IsNullOrWhiteSpace(token))
        {
            throw new InvalidOperationException(
                "Microsoft Graph returned no access token.");
        }

        const string select =
            "id,userPrincipalName,mail,givenName," +
            "surname,accountEnabled,userType";

        string? nextUrl =
            "https://graph.microsoft.com/v1.0/users" +
            "?$select=" + select + "&$top=100";

        var users =
            new Dictionary<Guid, M365DirectoryUserDto>();

        var visitedUrls =
            new HashSet<string>(StringComparer.Ordinal);

        while (nextUrl is not null)
        {
            if (!Uri.TryCreate(
                    nextUrl,
                    UriKind.Absolute,
                    out var nextUri) ||
                nextUri.Scheme != Uri.UriSchemeHttps ||
                nextUri.Host != "graph.microsoft.com" ||
                nextUri.Port != 443 ||
                nextUri.AbsolutePath != "/v1.0/users" ||
                !visitedUrls.Add(nextUrl) ||
                visitedUrls.Count > 100)
            {
                throw new InvalidOperationException(
                    "Invalid Microsoft Graph pagination.");
            }

            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                nextUri);

            request.Headers.Authorization =
                new AuthenticationHeaderValue(
                    "Bearer",
                    token);

            using var response =
                await _http.SendAsync(
                    request,
                    cancellationToken);

            response.EnsureSuccessStatusCode();

            var page =
                await response.Content
                    .ReadFromJsonAsync<GraphUsersPage>(
                        cancellationToken:
                            cancellationToken);

            if (page?.Value is null)
            {
                throw new InvalidOperationException(
                    "Invalid Microsoft Graph response.");
            }

            foreach (var user in page.Value)
            {
                // Only enabled internal members.
                // Guest users are not imported.

                if (user.AccountEnabled != true ||
                    !string.Equals(
                        user.UserType,
                        "Member",
                        StringComparison.OrdinalIgnoreCase) ||
                    !Guid.TryParse(
                        user.Id,
                        out var objectId))
                {
                    continue;
                }

                var name =
                    user.UserPrincipalName?.Trim();

                if (string.IsNullOrWhiteSpace(name) ||
                    name.Length > 256)
                {
                    continue;
                }

                users[objectId] = new M365DirectoryUserDto(
                    objectId,
                    name,
                    Limit(user.Mail, 254),
                    Limit(user.GivenName, 100),
                    Limit(user.Surname, 100));
            }

            // Prevent an accidental import of an
            // unlimited number of directory objects.
            if (users.Count > 10000)
            {
                throw new InvalidOperationException(
                    "M365 directory exceeds the configured " +
                    "10,000-user sync limit.");
            }

            nextUrl = page.NextLink;
        }

        return (
            connection.TenantId,
            users.Values
                .OrderBy(x => x.UserName)
                .ToList());
    }

    private static string? Limit(
        string? value,
        int maximumLength)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        var trimmed = value.Trim();

        return trimmed.Length <= maximumLength
            ? trimmed
            : trimmed[..maximumLength];
    }

    // ==============================================
    // GRAPH JSON MODELS
    // ==============================================

    private sealed class GraphUsersPage
    {
        [JsonPropertyName("value")]
        public List<GraphUser> Value { get; set; } = [];

        [JsonPropertyName("@odata.nextLink")]
        public string? NextLink { get; set; }
    }

    private sealed class GraphUser
    {
        [JsonPropertyName("id")]
        public string? Id { get; set; }

        [JsonPropertyName("userPrincipalName")]
        public string? UserPrincipalName { get; set; }

        [JsonPropertyName("mail")]
        public string? Mail { get; set; }

        [JsonPropertyName("givenName")]
        public string? GivenName { get; set; }

        [JsonPropertyName("surname")]
        public string? Surname { get; set; }

        [JsonPropertyName("accountEnabled")]
        public bool? AccountEnabled { get; set; }

        [JsonPropertyName("userType")]
        public string? UserType { get; set; }
    }
}
