using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Nodivra.Infrastructure.Data;

public static class NodivraDatabaseReadiness
{
    public static async Task ValidateAsync(
        string connectionString,
        ILogger logger,
        CancellationToken cancellationToken = default)
    {
        var validatedConnection =
            NodivraProductionDatabasePolicy.Validate(
                connectionString);

        var options =
            new DbContextOptionsBuilder<NodivraDbContext>()
                .UseSqlServer(validatedConnection)
                .Options;

        await using var database =
            new NodivraDbContext(options);

        // ==============================================
        // EF CORE MIGRATION HISTORY
        // ==============================================

        var expectedEfMigrations =
            database.Database.GetMigrations()
                .ToHashSet(StringComparer.Ordinal);

        var appliedEfMigrations =
            (await database.Database
                .GetAppliedMigrationsAsync(
                    cancellationToken))
                .ToHashSet(StringComparer.Ordinal);

        if (expectedEfMigrations.Count == 0 ||
            !expectedEfMigrations.SetEquals(
                appliedEfMigrations))
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Database EF migration " +
                "version does not match this release. " +
                "Run the Nodivra installer.");
        }

        // ==============================================
        // NODIVRA CUSTOM MIGRATIONS
        // ==============================================

        var expectedSchemaMigrations =
            NodivraSchemaUpgrader.RequiredMigrationIds

                .Concat(
                    NodivraProfileSchemaUpgrader
                        .RequiredMigrationIds)

                .ToHashSet(StringComparer.Ordinal);

        var appliedSchemaMigrations =
            new HashSet<string>(
                StringComparer.Ordinal);

        await using var connection =
            new SqlConnection(validatedConnection);

        await connection.OpenAsync(
            cancellationToken);

        await using (var command = new SqlCommand(
            """
            SELECT MigrationId
            FROM dbo.NodivraSchemaMigrations;
            """,
            connection))
        {
            await using var reader =
                await command.ExecuteReaderAsync(
                    cancellationToken);

            while (await reader.ReadAsync(
                cancellationToken))
            {
                appliedSchemaMigrations.Add(
                    reader.GetString(0));
            }
        }

        if (!expectedSchemaMigrations.SetEquals(
                appliedSchemaMigrations))
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Database schema version " +
                "does not match this release. " +
                "Run the Nodivra installer.");
        }

        // ==============================================
        // INSTALLATION COMPLETION MARKER
        // ==============================================

        await using var marker =
            new SqlCommand(
                """
                SELECT COUNT(*)
                FROM dbo.NodivraSetupState
                WHERE Id = 1;
                """,
                connection);

        var initialized =
            Convert.ToInt32(
                await marker.ExecuteScalarAsync(
                    cancellationToken)) == 1;

        if (!initialized)
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Database installation " +
                "has not been completed.");
        }

        // ==============================================
        // SYSTEM ADMINISTRATOR ROLE
        // ==============================================

        var administratorRoleExists =
            await database.Roles.AnyAsync(
                role =>
                    role.Name == "Administrator" &&
                    role.IsSystem,
                cancellationToken);

        if (!administratorRoleExists)
        {
            throw new InvalidOperationException(
                "NODIVRA SQL | Administrator " +
                "system role is missing.");
        }

        logger.LogInformation(
            "NODIVRA SQL | EF migration history SUCCESS");

        logger.LogInformation(
            "NODIVRA SQL | Schema migration history SUCCESS");

        logger.LogInformation(
            "NODIVRA SQL | Database readiness SUCCESS");
    }
}