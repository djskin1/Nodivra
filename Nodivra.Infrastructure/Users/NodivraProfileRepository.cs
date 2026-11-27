
using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;

namespace Nodivra.Infrastructure.Users;

public sealed class NodivraProfileRepository
{
    private readonly NodivraDbContext _database;

    public NodivraProfileRepository(
        NodivraDbContext database)
    {
        _database = database;
    }

    // ==================================================
    // GET USER PROFILE FROM SQL SERVER
    // ==================================================

    public async Task<NodivraProfileRecord?> GetAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        var connection =
            _database.Database.GetDbConnection();

        var openedHere =
            connection.State != ConnectionState.Open;

        if (openedHere)
        {
            await connection.OpenAsync(
                cancellationToken);
        }

        try
        {
            // Current dbo.Users has no Source column.
            // If Source or AccountType is added later,
            // read that column. Otherwise use Local.

            var sourceColumn =
                await GetSourceColumnAsync(
                    connection,
                    cancellationToken);

            var sourceExpression = sourceColumn is null
                ? "N'Local'"
                : $"""
                   COALESCE(
                       CONVERT(
                           nvarchar(64),
                           [{sourceColumn}]
                       ),
                       N'Local'
                   )
                   """;

            using var command =
                connection.CreateCommand();

            command.CommandText = $"""
                SELECT
                    [Id],
                    [UserName],
                    [Email],
                    [FirstName],
                    [LastName],
                    [PreferredLanguage],
                    [DisplayNameMode],
                    {sourceExpression} AS [AccountSource]
                FROM [dbo].[Users]
                WHERE [Id] = @id;
                """;

            AddParameter(
                command,
                "@id",
                userId);

            NodivraProfileRecord? record;

            using (var reader =
                await command.ExecuteReaderAsync(
                    cancellationToken))
            {
                if (!await reader.ReadAsync(
                    cancellationToken))
                {
                    return null;
                }

                record = new NodivraProfileRecord
                {
                    Id = reader.GetGuid(0),

                    UserName =
                        ReadString(reader, 1) ?? "",

                    Email =
                        ReadString(reader, 2),

                    FirstName =
                        ReadString(reader, 3),

                    LastName =
                        ReadString(reader, 4),

                    PreferredLanguage =
                        ReadString(reader, 5),

                    DisplayNameMode =
                        ReadString(reader, 6) ?? "UserName",

                    AccountSource =
                        ReadString(reader, 7) ?? "Local"
                };
            }

            // Read the assigned roles separately,
            // after closing the first data reader.

            record.Role = await ReadRolesAsync(
                connection,
                userId,
                cancellationToken);

            return record;
        }
        finally
        {
            if (openedHere)
            {
                await connection.CloseAsync();
            }
        }
    }

    // ==================================================
    // UPDATE PREFERRED LANGUAGE
    //
    // Only the selected user's language is changed.
    // ==================================================

    public async Task<bool> SetPreferredLanguageAsync(
        Guid userId,
        string language,
        CancellationToken cancellationToken = default)
    {
        if (language is not ("nl-NL" or "en-US"))
        {
            throw new ArgumentException(
                "Unsupported language.",
                nameof(language));
        }

        var connection =
            _database.Database.GetDbConnection();

        var openedHere =
            connection.State != ConnectionState.Open;

        if (openedHere)
        {
            await connection.OpenAsync(
                cancellationToken);
        }

        try
        {
            using var command =
                connection.CreateCommand();

            command.CommandText = """
                UPDATE [dbo].[Users]
                SET [PreferredLanguage] = @language
                WHERE [Id] = @id;
                """;

            AddParameter(
                command,
                "@language",
                language);

            AddParameter(
                command,
                "@id",
                userId);

            var affected =
                await command.ExecuteNonQueryAsync(
                    cancellationToken);

            return affected == 1;
        }
        finally
        {
            if (openedHere)
            {
                await connection.CloseAsync();
            }
        }
    }

    // ==================================================
    // Display settings
    // ==================================================

    public async Task<bool> SetDisplayNameModeAsync(Guid userId, string mode, CancellationToken cancellationToken = default)
    {
        if (mode is not ("UserName" or "FullName"))
        {
            throw new ArgumentException(
                "Invalid display name mode.",
                nameof(mode));
        }

        var affected =
            await _database.Database.ExecuteSqlInterpolatedAsync(
                $"""
             UPDATE [dbo].[Users]
             SET [DisplayNameMode] = {mode}
             WHERE [Id] = {userId}
             """,
                cancellationToken);

        return affected == 1;
    }

    // ==================================================
    // FIND ACCOUNT SOURCE COLUMN
    // ==================================================

    private static async Task<string?>
        GetSourceColumnAsync(
            DbConnection connection,
            CancellationToken cancellationToken)
    {
        using var command =
            connection.CreateCommand();

        command.CommandText = """
            SELECT CASE
                WHEN COL_LENGTH(
                    N'dbo.Users',
                    N'Source'
                ) IS NOT NULL
                    THEN N'Source'

                WHEN COL_LENGTH(
                    N'dbo.Users',
                    N'AccountType'
                ) IS NOT NULL
                    THEN N'AccountType'

                ELSE NULL
            END;
            """;

        var result =
            await command.ExecuteScalarAsync(
                cancellationToken);

        return result == DBNull.Value
            ? null
            : result?.ToString();
    }

    // ==================================================
    // READ ASSIGNED ROLES
    // ==================================================

    private static async Task<string?> ReadRolesAsync(
        DbConnection connection,
        Guid userId,
        CancellationToken cancellationToken)
    {
        // Check that the expected role schema exists.
        // Do not invent a role when it is unavailable.

        using (var check =
            connection.CreateCommand())
        {
            check.CommandText = """
                SELECT CASE
                    WHEN
                        OBJECT_ID(
                            N'dbo.UserRoles',
                            N'U'
                        ) IS NOT NULL

                        AND OBJECT_ID(
                            N'dbo.Roles',
                            N'U'
                        ) IS NOT NULL

                        AND COL_LENGTH(
                            N'dbo.UserRoles',
                            N'UserId'
                        ) IS NOT NULL

                        AND COL_LENGTH(
                            N'dbo.UserRoles',
                            N'RoleId'
                        ) IS NOT NULL

                        AND COL_LENGTH(
                            N'dbo.Roles',
                            N'Id'
                        ) IS NOT NULL

                        AND COL_LENGTH(
                            N'dbo.Roles',
                            N'Name'
                        ) IS NOT NULL

                    THEN 1
                    ELSE 0
                END;
                """;

            var available =
                Convert.ToInt32(
                    await check.ExecuteScalarAsync(
                        cancellationToken)) == 1;

            if (!available)
            {
                return null;
            }
        }

        using var command =
            connection.CreateCommand();

        command.CommandText = """
            SELECT STRING_AGG(
                CONVERT(
                    nvarchar(max),
                    r.[Name]
                ),
                N', '
            )
            FROM [dbo].[UserRoles] AS ur
            INNER JOIN [dbo].[Roles] AS r
                ON r.[Id] = ur.[RoleId]
            WHERE ur.[UserId] = @id;
            """;

        AddParameter(
            command,
            "@id",
            userId);

        var result =
            await command.ExecuteScalarAsync(
                cancellationToken);

        return result == DBNull.Value
            ? null
            : result?.ToString();
    }

    // ==================================================
    // SQL HELPERS
    // ==================================================

    private static string? ReadString(
        DbDataReader reader,
        int ordinal)
    {
        return reader.IsDBNull(ordinal)
            ? null
            : reader.GetString(ordinal);
    }

    private static void AddParameter(
        DbCommand command,
        string name,
        object value)
    {
        var parameter =
            command.CreateParameter();

        parameter.ParameterName = name;
        parameter.Value = value;

        command.Parameters.Add(parameter);
    }
}

// ======================================================
// INFRASTRUCTURE MODEL
//
// SQL data only.
// No dependency on Nodivra.Shared.
// ======================================================

public sealed class NodivraProfileRecord
{
    public Guid Id { get; set; }

    public string UserName { get; set; } = "";

    public string? Role { get; set; }

    public string AccountSource { get; set; } = "Local";

    public string? Email { get; set; }

    public string? FirstName { get; set; }

    public string? LastName { get; set; }

    public string? PreferredLanguage { get; set; }

    public string DisplayNameMode { get; set; } = "UserName";
}
