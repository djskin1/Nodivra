
using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;

namespace Nodivra.Infrastructure.Users;

/// <summary>
/// Read-only gebruiker uit de bestaande SQL-database.
/// Geen wachtwoord- of MFA-gegevens.
/// </summary>
public sealed record UserDirectoryRecord(
    Guid Id,
    string UserName,
    string? Email,
    string? FirstName,
    string? LastName,
    string? Role,
    string Source);

public sealed class NodivraUserDirectoryRepository
{
    private readonly NodivraDbContext _database;

    public NodivraUserDirectoryRepository(
        NodivraDbContext database)
    {
        _database = database;
    }

    // ==================================================
    // GET ALL USERS
    // ==================================================

    public async Task<IReadOnlyList<UserDirectoryRecord>>
        GetUsersAsync(
            CancellationToken cancellationToken = default)
    {
        var connection =
            _database.Database.GetDbConnection();

        var closeConnection =
            connection.State != ConnectionState.Open;

        if (closeConnection)
        {
            await connection.OpenAsync(cancellationToken);
        }

        try
        {
            var userColumns =
                await GetColumnsAsync(
                    connection,
                    "Users",
                    cancellationToken);

            var id = FindColumn(
                userColumns, "Id", "UserId");

            var userName = FindColumn(
                userColumns,
                "UserName",
                "Username",
                "LoginName");

            if (id is null || userName is null)
            {
                throw new InvalidOperationException(
                    "dbo.Users must contain a user ID " +
                    "and username column.");
            }

            var email = FindColumn(
                userColumns, "Email", "EmailAddress");

            var firstName = FindColumn(
                userColumns, "FirstName", "GivenName");

            var lastName = FindColumn(
                userColumns, "LastName", "Surname");

            var source = FindColumn(
                userColumns, "Source", "AccountType");

            var directRole = FindColumn(
                userColumns, "Role", "RoleName");

            var roleMapping =
                await GetRoleMappingAsync(
                    connection,
                    cancellationToken);

            string roleExpression;

            if (roleMapping is not null)
            {
                roleExpression = $"""
                    (
                        SELECT STRING_AGG(
                            CONVERT(nvarchar(max),
                                r.{Quote(roleMapping.RoleName)}),
                            N', '
                        )
                        FROM [dbo].{Quote(roleMapping.LinkTable)} AS ur
                        INNER JOIN [dbo].[Roles] AS r
                            ON r.{Quote(roleMapping.RoleId)}
                             = ur.{Quote(roleMapping.LinkRoleId)}
                        WHERE ur.{Quote(roleMapping.LinkUserId)}
                            = u.{Quote(id)}
                    )
                    """;
            }
            else
            {
                roleExpression = TextColumn(directRole);
            }

            using var command = connection.CreateCommand();

            command.CommandText = $"""
                SELECT
                    CONVERT(nvarchar(36), u.{Quote(id)}) AS [Id],
                    {TextColumn(userName)} AS [UserName],
                    {TextColumn(email)} AS [Email],
                    {TextColumn(firstName)} AS [FirstName],
                    {TextColumn(lastName)} AS [LastName],
                    {roleExpression} AS [Role],
                    {TextColumn(source)} AS [Source]
                FROM [dbo].[Users] AS u
                ORDER BY u.{Quote(userName)}
                """;

            var result = new List<UserDirectoryRecord>();

            await using var reader =
                await command.ExecuteReaderAsync(
                    cancellationToken);

            while (await reader.ReadAsync(cancellationToken))
            {
                var rawId = GetText(reader, 0);

                if (!Guid.TryParse(rawId, out var userId))
                {
                    throw new InvalidOperationException(
                        "dbo.Users contains a non-GUID user ID.");
                }

                result.Add(
                    new UserDirectoryRecord(
                        userId,
                        GetText(reader, 1) ?? "",
                        GetText(reader, 2),
                        GetText(reader, 3),
                        GetText(reader, 4),
                        GetText(reader, 5),
                        NormalizeSource(GetText(reader, 6))));
            }

            return result;
        }
        finally
        {
            if (closeConnection)
            {
                await connection.CloseAsync();
            }
        }
    }

    // ==================================================
    // AUTHORIZE MAIN ADMINISTRATOR
    //
    // No assumption about JWT role claims.
    // The JWT subject is checked against SQL.
    // ==================================================

    public async Task<bool> IsAdministratorAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        var connection =
            _database.Database.GetDbConnection();

        var closeConnection =
            connection.State != ConnectionState.Open;

        if (closeConnection)
        {
            await connection.OpenAsync(cancellationToken);
        }

        try
        {
            var userColumns =
                await GetColumnsAsync(
                    connection, "Users", cancellationToken);

            var id = FindColumn(
                userColumns, "Id", "UserId");

            if (id is null)
                return false;

            var roleMapping =
                await GetRoleMappingAsync(
                    connection,
                    cancellationToken);

            string roleCondition;

            if (roleMapping is not null)
            {
                roleCondition = $"""
                    EXISTS (
                        SELECT 1
                        FROM [dbo].{Quote(roleMapping.LinkTable)} AS ur
                        INNER JOIN [dbo].[Roles] AS r
                            ON r.{Quote(roleMapping.RoleId)}
                             = ur.{Quote(roleMapping.LinkRoleId)}
                        WHERE ur.{Quote(roleMapping.LinkUserId)}
                            = u.{Quote(id)}
                          AND LOWER(
                              CONVERT(nvarchar(128),
                                  r.{Quote(roleMapping.RoleName)})
                          ) IN (N'administrator', N'admin')
                    )
                    """;
            }
            else
            {
                var directRole = FindColumn(
                    userColumns, "Role", "RoleName");

                if (directRole is null)
                    return false;

                roleCondition = $"""
                    LOWER(
                        CONVERT(nvarchar(128),
                            u.{Quote(directRole)})
                    ) IN (N'administrator', N'admin')
                    """;
            }

            using var command = connection.CreateCommand();

            command.CommandText = $"""
                SELECT CASE WHEN EXISTS (
                    SELECT 1
                    FROM [dbo].[Users] AS u
                    WHERE u.{Quote(id)} = @userId
                      AND {roleCondition}
                )
                THEN 1 ELSE 0 END
                """;

            var parameter = command.CreateParameter();
            parameter.ParameterName = "@userId";
            parameter.Value = userId;

            command.Parameters.Add(parameter);

            var result = await command.ExecuteScalarAsync(
                cancellationToken);

            return Convert.ToInt32(result) == 1;
        }
        finally
        {
            if (closeConnection)
            {
                await connection.CloseAsync();
            }
        }
    }

    // ==================================================
    // EXISTING DATABASE COLUMN DISCOVERY
    //
    // Read metadata only. No schema modifications.
    // ==================================================

    private static async Task<List<string>> GetColumnsAsync(
        DbConnection connection,
        string table,
        CancellationToken cancellationToken)
    {
        using var command = connection.CreateCommand();

        command.CommandText = """
            SELECT c.[name]
            FROM sys.columns AS c
            INNER JOIN sys.tables AS t
                ON t.[object_id] = c.[object_id]
            INNER JOIN sys.schemas AS s
                ON s.[schema_id] = t.[schema_id]
            WHERE s.[name] = N'dbo'
              AND t.[name] = @table
            ORDER BY c.[column_id]
            """;

        var parameter = command.CreateParameter();
        parameter.ParameterName = "@table";
        parameter.Value = table;

        command.Parameters.Add(parameter);

        var columns = new List<string>();

        await using var reader =
            await command.ExecuteReaderAsync(cancellationToken);

        while (await reader.ReadAsync(cancellationToken))
        {
            columns.Add(reader.GetString(0));
        }

        return columns;
    }

    // ==================================================
    // DISCOVER EXISTING USER-ROLE RELATION
    // ==================================================

    private sealed record RoleMapping(
        string LinkTable,
        string LinkUserId,
        string LinkRoleId,
        string RoleId,
        string RoleName);

    private static async Task<RoleMapping?> GetRoleMappingAsync(
        DbConnection connection,
        CancellationToken cancellationToken)
    {
        var roles = await GetColumnsAsync(
            connection, "Roles", cancellationToken);

        var roleId = FindColumn(
            roles, "Id", "RoleId");

        var roleName = FindColumn(
            roles, "Name", "RoleName");

        if (roleId is null || roleName is null)
            return null;

        foreach (var linkTable in new[]
        {
            "UserRoles",
            "UserRoleAssignments",
            "UserRoleLinks"
        })
        {
            var columns = await GetColumnsAsync(
                connection,
                linkTable,
                cancellationToken);

            var linkUserId = FindColumn(
                columns, "UserId");

            var linkRoleId = FindColumn(
                columns, "RoleId");

            if (linkUserId is not null &&
                linkRoleId is not null)
            {
                return new RoleMapping(
                    linkTable,
                    linkUserId,
                    linkRoleId,
                    roleId,
                    roleName);
            }
        }

        return null;
    }

    private static string? FindColumn(
        IEnumerable<string> columns,
        params string[] names)
    {
        foreach (var name in names)
        {
            var match = columns.FirstOrDefault(
                column => string.Equals(
                    column,
                    name,
                    StringComparison.OrdinalIgnoreCase));

            if (match is not null)
                return match;
        }

        return null;
    }

    // Only database-discovered identifiers enter this function.

    private static string Quote(string identifier)
    {
        return "[" + identifier.Replace("]", "]]") + "]";
    }

    private static string TextColumn(string? column)
    {
        return column is null
            ? "CAST(NULL AS nvarchar(4000))"
            : $"CONVERT(nvarchar(4000), u.{Quote(column)})";
    }

    private static string? GetText(
        DbDataReader reader,
        int ordinal)
    {
        return reader.IsDBNull(ordinal)
            ? null
            : reader.GetString(ordinal);
    }

    private static string NormalizeSource(string? source)
    {
        if (string.Equals(
                source,
                "M365",
                StringComparison.OrdinalIgnoreCase) ||
            string.Equals(
                source,
                "Microsoft365",
                StringComparison.OrdinalIgnoreCase) ||
            string.Equals(
                source,
                "Entra",
                StringComparison.OrdinalIgnoreCase) ||
            string.Equals(
                source,
                "EntraID",
                StringComparison.OrdinalIgnoreCase))
        {
            return "M365";
        }

        return "Local";
    }
}
