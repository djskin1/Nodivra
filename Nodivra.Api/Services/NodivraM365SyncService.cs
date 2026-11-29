
using System.Data;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Api.Services;

public sealed class NodivraM365SyncService
{
    private readonly NodivraDbContext _db;
    private readonly HttpClient _http;
    private readonly IConfiguration _config;
    private readonly NodivraAuditService _audit;

    public NodivraM365SyncService(
        NodivraDbContext db,
        HttpClient http,
        IConfiguration config,
        NodivraAuditService audit)
    {
        _db = db;
        _http = http;
        _config = config;
        _audit = audit;
    }

    // ==============================================
    // CONFIGURATION
    // ==============================================

    public bool Configured => GetSettings() is not null;

    // ==============================================
    // PREVIEW USERS
    // ==============================================

    public async Task<M365Preview> PreviewAsync(
        CancellationToken cancellationToken)
    {
        var users = await FetchUsersAsync(
            cancellationToken);

        var preview = users
            .Take(20)
            .Select(user => new M365PreviewUser(
                user.Id,
                user.UserPrincipalName ?? "",
                user.Mail,
                user.GivenName,
                user.Surname))
            .ToArray();

        return new M365Preview(
            users.Count,
            preview);
    }

    // ==============================================
    // SYNCHRONIZE USERS
    // ==============================================

    public async Task<M365SyncResult> SynchronizeAsync(
        ClaimsPrincipal actor,
        string? ipAddress,
        CancellationToken cancellationToken)
    {
        var settings = GetSettings()
            ?? throw new InvalidOperationException(
                "Microsoft 365 configuration is missing.");

        // Fetch all remote pages before modifying SQL.
        var remoteUsers = await FetchUsersAsync(
            cancellationToken);

        var created = 0;
        var updated = 0;
        var skipped = 0;

        await using var transaction =
            await _db.Database.BeginTransactionAsync(
                IsolationLevel.Serializable,
                cancellationToken);

        // Existing accounts stay in Nodivra.
        var accounts = await _db.Users
            .ToListAsync(cancellationToken);

        var emailOwners = new Dictionary<Guid, string?>();

        var connection =
            _db.Database.GetDbConnection();

        await using (var command =
            connection.CreateCommand())
        {
            command.Transaction =
                transaction.GetDbTransaction();

            command.CommandText = """
                SELECT [Id], [Email]
                FROM [dbo].[Users];
                """;

            await using var reader =
                await command.ExecuteReaderAsync(
                    cancellationToken);

            while (await reader.ReadAsync(
                cancellationToken))
            {
                var id = reader.GetGuid(0);

                var email = reader.IsDBNull(1)
                    ? null
                    : reader.GetString(1);

                emailOwners[id] = email;
            }
        }

        var usedNames = new HashSet<string>(
            accounts.Select(x => x.NormalizedUserName),
            StringComparer.OrdinalIgnoreCase);

        var usedEmails =
            new Dictionary<string, Guid>(
                StringComparer.OrdinalIgnoreCase);

        foreach (var pair in emailOwners)
        {
            if (!string.IsNullOrWhiteSpace(pair.Value))
            {
                usedEmails.TryAdd(
                    pair.Value.Trim(),
                    pair.Key);
            }
        }

        var contactUpdates =
            new List<M365ContactUpdate>();

        // ==========================================
        // PROCESS REMOTE USERS
        // ==========================================

        foreach (var remoteUser in remoteUsers)
        {
            if (!Guid.TryParse(
                    remoteUser.Id,
                    out var objectId) ||
                objectId == Guid.Empty)
            {
                skipped++;
                continue;
            }

            var userName =
                remoteUser.UserPrincipalName?.Trim();

            if (string.IsNullOrWhiteSpace(userName) ||
                userName.Length > 100)
            {
                skipped++;
                continue;
            }

            var normalizedName =
                userName.ToUpperInvariant();

            var email = Limit(
                remoteUser.Mail,
                254);

            var firstName = Limit(
                remoteUser.GivenName,
                100);

            var lastName = Limit(
                remoteUser.Surname,
                100);

            // Identity matching is based on
            // Tenant ID + Entra Object ID.
            //
            // Never match accounts by username alone.

            var existing = accounts.FirstOrDefault(x =>
                x.Source == "M365" &&
                x.EntraTenantId == settings.TenantId &&
                x.EntraObjectId == objectId);

            // ======================================
            // USERNAME COLLISION
            // ======================================

            if (usedNames.Contains(normalizedName) &&
                (existing is null ||
                 !string.Equals(
                     existing.NormalizedUserName,
                     normalizedName,
                     StringComparison.OrdinalIgnoreCase)))
            {
                skipped++;
                continue;
            }

            // ======================================
            // EMAIL COLLISION
            // ======================================

            if (!string.IsNullOrWhiteSpace(email) &&
                usedEmails.TryGetValue(
                    email,
                    out var emailOwner) &&
                (existing is null ||
                 existing.Id != emailOwner))
            {
                skipped++;
                continue;
            }

            // ======================================
            // CREATE M365 USER
            // ======================================

            if (existing is null)
            {
                var user = new NodivraUserRecord
                {
                    Id = Guid.NewGuid(),

                    UserName = userName,

                    NormalizedUserName =
                        normalizedName,

                    Source = "M365",

                    EntraTenantId =
                        settings.TenantId,

                    EntraObjectId =
                        objectId,

                    IsActive = true
                };

                // M365 accounts must never receive
                // a known local password.
                //
                // Generate a random unusable password.
                // Interactive Microsoft sign-in
                // will be implemented separately.

                var randomPassword =
                    Convert.ToBase64String(
                        RandomNumberGenerator.GetBytes(64));

                var hasher =
                    new PasswordHasher<NodivraUserRecord>();

                user.PasswordHash =
                    hasher.HashPassword(
                        user,
                        randomPassword);

                _db.Users.Add(user);

                accounts.Add(user);

                usedNames.Add(normalizedName);

                if (!string.IsNullOrWhiteSpace(email))
                {
                    usedEmails[email] = user.Id;
                }

                contactUpdates.Add(
                    new M365ContactUpdate(
                        user.Id,
                        email,
                        firstName,
                        lastName));

                created++;
            }
            else
            {
                // ==================================
                // UPDATE EXISTING M365 USER
                // ==================================

                if (!string.Equals(
                        existing.NormalizedUserName,
                        normalizedName,
                        StringComparison.OrdinalIgnoreCase))
                {
                    usedNames.Remove(
                        existing.NormalizedUserName);

                    usedNames.Add(
                        normalizedName);
                }

                existing.UserName = userName;

                existing.NormalizedUserName =
                    normalizedName;

                if (!string.IsNullOrWhiteSpace(email))
                {
                    usedEmails[email] = existing.Id;
                }

                contactUpdates.Add(
                    new M365ContactUpdate(
                        existing.Id,
                        email,
                        firstName,
                        lastName));

                updated++;
            }
        }

        // ==========================================
        // SAVE IDENTITIES
        // ==========================================

        await _db.SaveChangesAsync(
            cancellationToken);

        // The existing Nodivra user entity maps
        // authentication columns only.
        //
        // Contact details are saved via SQL,
        // consistent with the current repositories.

        foreach (var contact in contactUpdates)
        {
            await _db.Database.ExecuteSqlInterpolatedAsync(
                $"""
                UPDATE [dbo].[Users]
                SET
                    [Email] = {contact.Email},
                    [FirstName] = {contact.FirstName},
                    [LastName] = {contact.LastName}
                WHERE [Id] = {contact.Id}
                  AND [Source] = N'M365';
                """,
                cancellationToken);
        }

        // ==========================================
        // AUDIT REGISTRATION
        // ==========================================

        await _audit.WriteAsync(
            actor,
            "M365.UsersSynchronized",
            "Success",
            targetType: "Tenant",
            targetId:
                settings.TenantId.ToString("D"),
            ipAddress: ipAddress,
            cancellationToken: cancellationToken);

        await transaction.CommitAsync(
            cancellationToken);

        return new M365SyncResult(
            remoteUsers.Count,
            created,
            updated,
            skipped);
    }

    // ==============================================
    // FETCH USERS FROM MICROSOFT GRAPH
    // ==============================================

    private async Task<List<GraphUser>> FetchUsersAsync(
        CancellationToken cancellationToken)
    {
        var settings = GetSettings()
            ?? throw new InvalidOperationException(
                "Microsoft 365 configuration is missing.");

        // ==========================================
        // REQUEST APPLICATION TOKEN
        // ==========================================

        var tokenUrl =
            $"https://login.microsoftonline.com/" +
            $"{settings.TenantId:D}/oauth2/v2.0/token";

        using var tokenResponse =
            await _http.PostAsync(
                tokenUrl,
                new FormUrlEncodedContent(
                    new Dictionary<string, string>
                    {
                        ["client_id"] =
                            settings.ClientId.ToString("D"),

                        ["client_secret"] =
                            settings.ClientSecret,

                        ["scope"] =
                            "https://graph.microsoft.com/.default",

                        ["grant_type"] =
                            "client_credentials"
                    }),
                cancellationToken);

        tokenResponse.EnsureSuccessStatusCode();

        using var tokenDocument =
            await JsonDocument.ParseAsync(
                await tokenResponse.Content.ReadAsStreamAsync(
                    cancellationToken),
                cancellationToken: cancellationToken);

        var accessToken =
            tokenDocument.RootElement
                .GetProperty("access_token")
                .GetString();

        if (string.IsNullOrWhiteSpace(accessToken))
        {
            throw new InvalidOperationException(
                "Microsoft Graph access token is missing.");
        }

        // ==========================================
        // GRAPH USER PAGINATION
        // ==========================================

        const string fields =
            "id,userPrincipalName,mail," +
            "givenName,surname,accountEnabled,userType";

        string? url =
            $"https://graph.microsoft.com/v1.0/users" +
            $"?$select={fields}&$top=100";

        var users = new List<GraphUser>();

        var visited =
            new HashSet<string>(
                StringComparer.OrdinalIgnoreCase);

        while (url is not null)
        {
            // Accept pagination only from the
            // Microsoft Graph users endpoint.
            // Never forward tokens to arbitrary hosts.

            if (!Uri.TryCreate(
                    url,
                    UriKind.Absolute,
                    out var uri) ||
                uri.Scheme != Uri.UriSchemeHttps ||
                uri.Host != "graph.microsoft.com" ||
                !uri.AbsolutePath.StartsWith(
                    "/v1.0/users",
                    StringComparison.OrdinalIgnoreCase) ||
                !visited.Add(url) ||
                visited.Count > 250)
            {
                throw new InvalidOperationException(
                    "Microsoft Graph pagination is invalid.");
            }

            using var request =
                new HttpRequestMessage(
                    HttpMethod.Get,
                    uri);

            request.Headers.Authorization =
                new AuthenticationHeaderValue(
                    "Bearer",
                    accessToken);

            using var response =
                await _http.SendAsync(
                    request,
                    cancellationToken);

            response.EnsureSuccessStatusCode();

            var page =
                await response.Content
                    .ReadFromJsonAsync<GraphPage>(
                        cancellationToken:
                            cancellationToken);

            if (page is null)
            {
                throw new InvalidOperationException(
                    "Microsoft Graph returned an invalid response.");
            }

            foreach (var user in page.Value)
            {
                // Only active internal users.
                // Exclude guests and disabled accounts.

                if (user.AccountEnabled == true &&
                    string.Equals(
                        user.UserType,
                        "Member",
                        StringComparison.OrdinalIgnoreCase))
                {
                    users.Add(user);
                }
            }

            url = page.NextLink;
        }

        return users;
    }

    // ==============================================
    // READ APPLICATION CONFIGURATION
    // ==============================================

    private M365Settings? GetSettings()
    {
        if (!Guid.TryParse(
                _config["M365:TenantId"],
                out var tenantId) ||
            tenantId == Guid.Empty)
        {
            return null;
        }

        if (!Guid.TryParse(
                _config["M365:ClientId"],
                out var clientId) ||
            clientId == Guid.Empty)
        {
            return null;
        }

        var clientSecret =
            _config["M365:ClientSecret"];

        if (string.IsNullOrWhiteSpace(clientSecret))
        {
            return null;
        }

        return new M365Settings(
            tenantId,
            clientId,
            clientSecret);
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
    // INTERNAL MODELS
    // ==============================================

    private sealed record M365Settings(
        Guid TenantId,
        Guid ClientId,
        string ClientSecret);

    private sealed record M365ContactUpdate(
        Guid Id,
        string? Email,
        string? FirstName,
        string? LastName);

    private sealed class GraphPage
    {
        [JsonPropertyName("value")]
        public List<GraphUser> Value { get; set; } = [];

        [JsonPropertyName("@odata.nextLink")]
        public string? NextLink { get; set; }
    }

    private sealed class GraphUser
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = "";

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

// ==============================================
// API RESPONSE MODELS
// ==============================================

public sealed record M365PreviewUser(
    string ObjectId,
    string UserName,
    string? Email,
    string? FirstName,
    string? LastName);

public sealed record M365Preview(
    int Total,
    M365PreviewUser[] Users);

public sealed record M365SyncResult(
    int Found,
    int Created,
    int Updated,
    int Skipped);
