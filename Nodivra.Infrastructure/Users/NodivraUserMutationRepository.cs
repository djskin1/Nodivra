
using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;

namespace Nodivra.Infrastructure.Users;

public enum UserMutationResult
{
    Success,
    NotFound,
    NotLocal,
    EmailAlreadyUsed,
    RoleSchemaUnavailable
}

public sealed class NodivraUserMutationRepository
{
    private readonly NodivraDbContext _database;

    public NodivraUserMutationRepository(
        NodivraDbContext database)
    {
        _database = database;
    }

    // ==================================================
    // UPDATE LOCAL USER
    //
    // Only Email, FirstName and LastName are changed.
    // UserName, PasswordHash, IsActive and roles remain.
    // ==================================================

    public async Task<UserMutationResult> UpdateLocalAsync(
        Guid userId,
        string email,
        string? firstName,
        string? lastName,
        CancellationToken cancellationToken = default)
    {
        var connection =
            _database.Database.GetDbConnection();

        var openedHere =
            connection.State != ConnectionState.Open;

        if (openedHere)
        {
            await connection.OpenAsync(cancellationToken);
        }

        try
        {
            await using var transaction =
                await connection.BeginTransactionAsync(
                    IsolationLevel.Serializable,
                    cancellationToken);

            var source = await ReadSourceAsync(
                connection,
                transaction,
                userId,
                cancellationToken);

            if (source is null)
            {
                return UserMutationResult.NotFound;
            }

            if (!IsLocal(source))
            {
                return UserMutationResult.NotLocal;
            }

            // Check for duplicate email addresses.
            // The transaction prevents concurrent updates
            // from passing this check simultaneously.

            using (var check = CreateCommand(
                connection, transaction))
            {
                check.CommandText = """
                    SELECT TOP (1) [Id]
                    FROM [dbo].[Users] WITH (UPDLOCK, HOLDLOCK)
                    WHERE [Id] <> @id
                      AND LOWER(LTRIM(RTRIM([Email])))
                          = LOWER(@email);
                    """;

                Add(check, "@id", userId);
                Add(check, "@email", email);

                var duplicate =
                    await check.ExecuteScalarAsync(
                        cancellationToken);

                if (duplicate is not null &&
                    duplicate != DBNull.Value)
                {
                    return UserMutationResult.EmailAlreadyUsed;
                }
            }

            // Save the three editable columns.

            using (var update = CreateCommand(
                connection, transaction))
            {
                update.CommandText = """
                    UPDATE [dbo].[Users]
                    SET
                        [Email] = @email,
                        [FirstName] = @firstName,
                        [LastName] = @lastName
                    WHERE [Id] = @id;
                    """;

                Add(update, "@id", userId);
                Add(update, "@email", email);
                Add(update, "@firstName", Optional(firstName));
                Add(update, "@lastName", Optional(lastName));

                var affected =
                    await update.ExecuteNonQueryAsync(
                        cancellationToken);

                if (affected != 1)
                {
                    return UserMutationResult.NotFound;
                }
            }

            await transaction.CommitAsync(
                cancellationToken);

            return UserMutationResult.Success;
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
    // DELETE LOCAL USER
    //
    // Role memberships are removed first.
    // Other foreign-key dependencies block deletion.
    // The entire operation is one transaction.
    // ==================================================

    public async Task<UserMutationResult> DeleteLocalAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        var connection =
            _database.Database.GetDbConnection();

        var openedHere =
            connection.State != ConnectionState.Open;

        if (openedHere)
        {
            await connection.OpenAsync(cancellationToken);
        }

        try
        {
            await using var transaction =
                await connection.BeginTransactionAsync(
                    IsolationLevel.Serializable,
                    cancellationToken);

            var source = await ReadSourceAsync(
                connection,
                transaction,
                userId,
                cancellationToken);

            if (source is null)
            {
                return UserMutationResult.NotFound;
            }

            if (!IsLocal(source))
            {
                return UserMutationResult.NotLocal;
            }

            // dbo.UserRoles exists in the NODIVRA
            // database. Verify the UserId column
            // before removing any records.

            var userRoleColumn =
                await FindColumnAsync(
                    connection,
                    transaction,
                    "UserRoles",
                    "UserId",
                    cancellationToken);

            if (userRoleColumn is null)
            {
                return UserMutationResult.RoleSchemaUnavailable;
            }

            // Only remove the user's role assignments.
            // Do not delete roles themselves.

            using (var removeRoles = CreateCommand(
                connection, transaction))
            {
                removeRoles.CommandText = $"""
                    DELETE FROM [dbo].[UserRoles]
                    WHERE {Quote(userRoleColumn)} = @id;
                    """;

                Add(removeRoles, "@id", userId);

                await removeRoles.ExecuteNonQueryAsync(
                    cancellationToken);
            }

            // Delete the local account itself.

            using (var removeUser = CreateCommand(
                connection, transaction))
            {
                removeUser.CommandText = """
                    DELETE FROM [dbo].[Users]
                    WHERE [Id] = @id;
                    """;

                Add(removeUser, "@id", userId);

                var affected =
                    await removeUser.ExecuteNonQueryAsync(
                        cancellationToken);

                if (affected != 1)
                {
                    return UserMutationResult.NotFound;
                }
            }

            await transaction.CommitAsync(
                cancellationToken);

            return UserMutationResult.Success;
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
    // CHECK ACCOUNT SOURCE
    //
    // The current dbo.Users table has no Source column.
    // In that schema, users are local accounts.
    // If Source or AccountType is added later, M365
    // accounts are rejected by this repository.
    // ==================================================

    private static async Task<string?> ReadSourceAsync(
        DbConnection connection,
        DbTransaction transaction,
        Guid userId,
        CancellationToken cancellationToken)
    {
        var sourceColumn =
            await FindColumnAsync(
                connection,
                transaction,
                "Users",
                "Source",
                cancellationToken);

        sourceColumn ??=
            await FindColumnAsync(
                connection,
                transaction,
                "Users",
                "AccountType",
                cancellationToken);

        var sourceExpression = sourceColumn is null
            ? "N'Local'"
            : $"""
               COALESCE(
                   CONVERT(nvarchar(64),
                       {Quote(sourceColumn)}),
                   N'Local'
               )
               """;

        using var command = CreateCommand(
            connection, transaction);

        command.CommandText = $"""
            SELECT {sourceExpression}
            FROM [dbo].[Users] WITH (UPDLOCK, HOLDLOCK)
            WHERE [Id] = @id;
            """;

        Add(command, "@id", userId);

        var result =
            await command.ExecuteScalarAsync(
                cancellationToken);

        return result?.ToString();
    }

    // ==================================================
    // READ DATABASE COLUMN METADATA
    // ==================================================

    private static async Task<string?> FindColumnAsync(
        DbConnection connection,
        DbTransaction transaction,
        string table,
        string column,
        CancellationToken cancellationToken)
    {
        using var command = CreateCommand(
            connection, transaction);

        command.CommandText = """
            SELECT TOP (1) c.[name]
            FROM sys.columns AS c
            INNER JOIN sys.tables AS t
                ON t.[object_id] = c.[object_id]
            INNER JOIN sys.schemas AS s
                ON s.[schema_id] = t.[schema_id]
            WHERE s.[name] = N'dbo'
              AND t.[name] = @table
              AND c.[name] = @column;
            """;

        Add(command, "@table", table);
        Add(command, "@column", column);

        var result =
            await command.ExecuteScalarAsync(
                cancellationToken);

        return result?.ToString();
    }

    // ==================================================
    // SQL HELPERS
    // ==================================================

    private static DbCommand CreateCommand(
        DbConnection connection,
        DbTransaction transaction)
    {
        var command = connection.CreateCommand();

        command.Transaction = transaction;

        return command;
    }

    private static void Add(
        DbCommand command,
        string name,
        object? value)
    {
        var parameter = command.CreateParameter();

        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;

        command.Parameters.Add(parameter);
    }

    private static object Optional(string? value)
    {
        return string.IsNullOrWhiteSpace(value)
            ? DBNull.Value
            : value.Trim();
    }

    private static string Quote(string identifier)
    {
        return "[" + identifier.Replace("]", "]]") + "]";
    }

    private static bool IsLocal(string source)
    {
        return string.Equals(
                   source,
                   "Local",
                   StringComparison.OrdinalIgnoreCase)
               ||
               string.Equals(
                   source,
                   "LocalUser",
                   StringComparison.OrdinalIgnoreCase);
    }
}
