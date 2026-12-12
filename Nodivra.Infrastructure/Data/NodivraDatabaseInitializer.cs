
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Infrastructure.Data;

public static class NodivraDatabaseInitializer
{
    public static async Task InitializeAsync(
        string connectionString,
        ILogger logger,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException(
                "Nodivra database connection string is missing.");
        }

        var sql = new SqlConnectionStringBuilder(
            connectionString);

        if (string.IsNullOrWhiteSpace(sql.InitialCatalog))
        {
            throw new InvalidOperationException(
                "Nodivra database name is missing.");
        }

        // Voorkom gelijktijdige installatie door Web en API.
        var lockResource =
            $"Nodivra.DatabaseSetup.{sql.InitialCatalog.ToUpperInvariant()}";

        var master = new SqlConnectionStringBuilder(
            connectionString)
        {
            InitialCatalog = "master",
            Pooling = false
        };

        await using var lockConnection =
            new SqlConnection(master.ConnectionString);

        try
        {
            await lockConnection.OpenAsync(cancellationToken);

            await using var lockCommand = new SqlCommand(
                """
                DECLARE @result int;

                EXEC @result = sys.sp_getapplock
                    @Resource = @resource,
                    @LockMode = N'Exclusive',
                    @LockOwner = N'Session',
                    @LockTimeout = 120000;

                SELECT @result;
                """,
                lockConnection);

            lockCommand.CommandTimeout = 130;

            lockCommand.Parameters.AddWithValue(
                "@resource", lockResource);

            var lockResult = Convert.ToInt32(
                await lockCommand.ExecuteScalarAsync(
                    cancellationToken));

            if (lockResult < 0)
            {
                throw new InvalidOperationException(
                    $"Nodivra database setup lock failed: {lockResult}");
            }

            var options =
                new DbContextOptionsBuilder<NodivraDbContext>()
                    .UseSqlServer(connectionString)
                    .Options;

            await using var database =
                new NodivraDbContext(options);

            // 1. Bestaande EF Core-migraties.
            var migrations = database.Database
                .GetMigrations()
                .ToArray();

            if (migrations.Length == 0)
            {
                throw new InvalidOperationException(
                    "No Nodivra database migrations found.");
            }

            if (await database.Database.CanConnectAsync(
                    cancellationToken))
            {
                var applied = (await database.Database
                    .GetAppliedMigrationsAsync(cancellationToken))
                    .ToArray();

                if (applied.Except(migrations).Any())
                {
                    throw new InvalidOperationException(
                        "Unknown database migrations detected.");
                }

                if (applied.Length == 0)
                {
                    await using var checkConnection =
                        new SqlConnection(connectionString);

                    await checkConnection.OpenAsync(
                        cancellationToken);

                    await using var check = new SqlCommand(
                        """
                        SELECT COUNT(*)
                        FROM sys.tables
                        WHERE name IN
                        (
                            N'Users', N'UserRoles', N'Devices',
                            N'Roles', N'Permissions', N'RolePermissions'
                        );
                        """,
                        checkConnection);

                    if (Convert.ToInt32(
                        await check.ExecuteScalarAsync(
                            cancellationToken)) > 0)
                    {
                        throw new InvalidOperationException(
                            "Existing tables without EF migration history.");
                    }
                }
            }

            await database.Database.MigrateAsync(
                migrations.Last(),
                cancellationToken);

            logger.LogInformation(
                "NODIVRA base database migrations completed.");

            // 2. Bestaande aanvullende SQL-schema-upgrades.
            await using var connection =
                new SqlConnection(connectionString);

            await connection.OpenAsync(cancellationToken);

            await NodivraSchemaUpgrader.ApplyAsync(
                connection,
                cancellationToken);

            await NodivraProfileSchemaUpgrader.ApplyAsync(
                connection,
                cancellationToken);

            logger.LogInformation(
                "NODIVRA schema upgrades completed.");

            // 3. Rollen en permissies bij een nieuwe installatie.
            if (!await database.Roles.AnyAsync(
                    cancellationToken))
            {
                await NodivraSecuritySeeder.SeedAsync(
                    database,
                    cancellationToken);

                logger.LogInformation(
                    "NODIVRA roles and permissions initialized.");
            }

            // 4. Installatie pas na succesvolle initialisatie markeren.
            await using var marker = new SqlCommand(
                """
                IF OBJECT_ID(N'dbo.NodivraSetupState', N'U') IS NULL
                BEGIN
                    CREATE TABLE dbo.NodivraSetupState
                    (
                        Id TINYINT NOT NULL PRIMARY KEY,
                        DatabaseInitializedUtc DATETIME2(3)
                            NOT NULL DEFAULT SYSUTCDATETIME(),
                        CHECK (Id = 1)
                    );
                END;

                IF NOT EXISTS
                (
                    SELECT 1
                    FROM dbo.NodivraSetupState
                    WHERE Id = 1
                )
                BEGIN
                    INSERT INTO dbo.NodivraSetupState (Id)
                    VALUES (1);
                END;
                """,
                connection);

            await marker.ExecuteNonQueryAsync(cancellationToken);

            logger.LogInformation(
                "NODIVRA database initialization SUCCESS.");
        }
        catch (Exception ex)
        {
            logger.LogCritical(
                ex,
                "NODIVRA database initialization FAILED.");

            throw;
        }
    }
}