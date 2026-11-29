
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;

namespace Nodivra.Api.Services;

public sealed record M365SettingsDto(
    bool IsEnabled,
    Guid? TenantId,
    Guid? ClientId,
    bool HasSecret,
    DateTimeOffset? LastSyncUtc);

public sealed record M365SaveSettingsRequest(
    bool IsEnabled,
    Guid? TenantId,
    Guid? ClientId,
    string? ClientSecret);

public sealed record M365ConnectionCredentials(
    Guid TenantId,
    Guid ClientId,
    string ClientSecret);

public sealed class NodivraM365SettingsService
{
    private readonly NodivraDbContext _db;
    private readonly IDataProtector _protector;

    public NodivraM365SettingsService(
        NodivraDbContext db,
        IDataProtectionProvider protection)
    {
        _db = db;

        _protector = protection.CreateProtector(
            "Nodivra.M365.ConnectionSecret.v1");
    }

    public async Task<M365SettingsDto> GetAsync(
        CancellationToken cancellationToken = default)
    {
        var row = await ReadAsync(cancellationToken);

        if (row is null)
        {
            return new M365SettingsDto(
                false, null, null, false, null);
        }

        return new M365SettingsDto(
            row.IsEnabled,
            row.TenantId,
            row.ClientId,
            !string.IsNullOrEmpty(row.SecretProtected),
            row.LastSyncUtc);
    }

    public async Task<M365SettingsDto> SaveAsync(
        M365SaveSettingsRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var previous = await ReadAsync(cancellationToken);

        // Empty field keeps the stored secret.
        var encrypted = previous?.SecretProtected;

        if (!string.IsNullOrEmpty(request.ClientSecret))
        {
            if (request.ClientSecret.Length > 4096)
            {
                throw new ArgumentException(
                    "Client secret exceeds 4096 characters.");
            }

            encrypted = _protector.Protect(
                request.ClientSecret);
        }

        if (request.IsEnabled &&
            (request.TenantId is null ||
             request.TenantId == Guid.Empty ||
             request.ClientId is null ||
             request.ClientId == Guid.Empty ||
             string.IsNullOrEmpty(encrypted)))
        {
            throw new ArgumentException(
                "Tenant ID, Client ID and Client Secret " +
                "are required when enabling Microsoft 365.");
        }

        // An administrator can disable the connection
        // without deleting its saved configuration.

        var updated = await _db.Database
            .ExecuteSqlInterpolatedAsync(
                $"""
                UPDATE dbo.NodivraM365Connections
                SET
                    IsEnabled = {request.IsEnabled},
                    TenantId = {request.TenantId},
                    ClientId = {request.ClientId},
                    SecretProtected = {encrypted},
                    UpdatedUtc = {DateTimeOffset.UtcNow}
                WHERE Id = 1;
                """,
                cancellationToken);

        if (updated != 1)
        {
            throw new InvalidOperationException(
                "M365 settings row is missing.");
        }

        return await GetAsync(cancellationToken);
    }

    public async Task<M365ConnectionCredentials?>
        GetEnabledConnectionAsync(
            CancellationToken cancellationToken = default)
    {
        var row = await ReadAsync(cancellationToken);

        if (row is null || !row.IsEnabled)
            return null;

        if (row.TenantId is null ||
            row.ClientId is null ||
            string.IsNullOrEmpty(row.SecretProtected))
        {
            throw new InvalidOperationException(
                "Microsoft 365 connection is incomplete.");
        }

        return new M365ConnectionCredentials(
            row.TenantId.Value,
            row.ClientId.Value,
            _protector.Unprotect(row.SecretProtected));
    }

    public async Task DeleteAsync(
        CancellationToken cancellationToken = default)
    {
        // Does not delete synchronized directory users,
        // local accounts or assigned Nodivra roles.

        await _db.Database.ExecuteSqlRawAsync(
            """
            UPDATE dbo.NodivraM365Connections
            SET
                IsEnabled = 0,
                TenantId = NULL,
                ClientId = NULL,
                SecretProtected = NULL,
                UpdatedUtc = SYSUTCDATETIME(),
                LastSyncUtc = NULL
            WHERE Id = 1;
            """,
            cancellationToken);
    }

    private async Task<SavedRow?> ReadAsync(
        CancellationToken cancellationToken)
    {
        var connection = _db.Database.GetDbConnection();

        var openedHere =
            connection.State !=
            System.Data.ConnectionState.Open;

        if (openedHere)
            await connection.OpenAsync(cancellationToken);

        try
        {
            await using var command =
                connection.CreateCommand();

            command.CommandText = """
                SELECT
                    IsEnabled,
                    TenantId,
                    ClientId,
                    SecretProtected,
                    LastSyncUtc
                FROM dbo.NodivraM365Connections
                WHERE Id = 1;
                """;

            await using var reader =
                await command.ExecuteReaderAsync(
                    cancellationToken);

            if (!await reader.ReadAsync(cancellationToken))
                return null;

            return new SavedRow(
                reader.GetBoolean(0),
                reader.IsDBNull(1)
                    ? null : reader.GetGuid(1),
                reader.IsDBNull(2)
                    ? null : reader.GetGuid(2),
                reader.IsDBNull(3)
                    ? null : reader.GetString(3),
                reader.IsDBNull(4)
                    ? null : reader.GetFieldValue<DateTimeOffset>(4));
        }
        finally
        {
            if (openedHere)
                await connection.CloseAsync();
        }
    }

    private sealed record SavedRow(
        bool IsEnabled,
        Guid? TenantId,
        Guid? ClientId,
        string? SecretProtected,
        DateTimeOffset? LastSyncUtc);
}
