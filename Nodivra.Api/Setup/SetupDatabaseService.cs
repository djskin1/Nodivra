
using Microsoft.Data.SqlClient;
using Nodivra.Shared;
using Nodivra.Infrastructure.Data;

namespace Nodivra.Api.Setup;

public sealed class SetupDatabaseService
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<SetupDatabaseService> _logger;

    public SetupDatabaseService(
        IConfiguration configuration,
        ILogger<SetupDatabaseService> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    // ==================================================
    // DATABASE CONNECTION
    // ==================================================

    private string? GetConnectionString()
    {
        return _configuration.GetConnectionString(
            "NodivraDatabase");
    }

    // ==================================================
    // DATABASE STATUS
    // ==================================================

    public async Task<SetupDatabaseStatus> GetStatusAsync(
        CancellationToken cancellationToken = default)
    {
        var connectionString = GetConnectionString();

        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return new SetupDatabaseStatus();
        }

        try
        {
            await using var connection =
                new SqlConnection(connectionString);

            await connection.OpenAsync(cancellationToken);

            var initialized = await IsInitializedAsync(
                connection,
                cancellationToken);

            return new SetupDatabaseStatus
            {
                DatabaseConnected = true,
                DatabaseInitialized = initialized
            };
        }
        catch (SqlException ex)
        {
            _logger.LogWarning(
                ex,
                "NODIVRA database is unavailable.");

            return new SetupDatabaseStatus();
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(
                ex,
                "NODIVRA database configuration is invalid.");

            return new SetupDatabaseStatus();
        }
    }

    // ==================================================
    // CHECK INSTALLATION MARKER
    // ==================================================

    private static async Task<bool> IsInitializedAsync(
        SqlConnection connection,
        CancellationToken cancellationToken)
    {
        const string checkTableSql = """
            SELECT COUNT(1)
            FROM sys.tables
            WHERE object_id =
                OBJECT_ID(N'dbo.NodivraSetupState', N'U');
            """;

        await using var checkTable =
            new SqlCommand(checkTableSql, connection);

        var tableExists = Convert.ToInt32(
            await checkTable.ExecuteScalarAsync(
                cancellationToken));

        if (tableExists == 0)
        {
            return false;
        }

        const string checkRecordSql = """
            SELECT COUNT(1)
            FROM dbo.NodivraSetupState
            WHERE Id = 1;
            """;

        await using var checkRecord =
            new SqlCommand(checkRecordSql, connection);

        var recordExists = Convert.ToInt32(
            await checkRecord.ExecuteScalarAsync(
                cancellationToken));

        return recordExists > 0;
    }

    // ==================================================
    // DATABASE INITIALIZATION
    // ==================================================

    public async Task InitializeAsync(
        CancellationToken cancellationToken = default)
    {
        var connectionString = GetConnectionString();

        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException(
                "NodivraDatabase connection string is missing.");
        }

        await using var connection =
            new SqlConnection(connectionString);

        await connection.OpenAsync(cancellationToken);

        // ==============================================
        // STEP 1 - INITIALIZE SETUP MARKER
        // ==============================================

        // De bestaande transactie blijft behouden.
        // De schema-upgrader start later zijn eigen
        // transactie, nadat deze is afgerond.

        await using (var transaction =
            (SqlTransaction)await connection
                .BeginTransactionAsync(cancellationToken))
        {
            const string createTableSql = """
                IF OBJECT_ID(
                    N'dbo.NodivraSetupState',
                    N'U'
                ) IS NULL
                BEGIN
                    CREATE TABLE dbo.NodivraSetupState
                    (
                        Id TINYINT NOT NULL
                            CONSTRAINT PK_NodivraSetupState
                            PRIMARY KEY,

                        DatabaseInitializedUtc DATETIME2(3)
                            NOT NULL
                            CONSTRAINT DF_NodivraSetupState_Date
                            DEFAULT SYSUTCDATETIME(),

                        CONSTRAINT CK_NodivraSetupState_Id
                            CHECK (Id = 1)
                    );
                END;
                """;

            await using (var command =
                new SqlCommand(
                    createTableSql,
                    connection,
                    transaction))
            {
                await command.ExecuteNonQueryAsync(
                    cancellationToken);
            }

            const string insertSql = """
                IF NOT EXISTS
                (
                    SELECT 1
                    FROM dbo.NodivraSetupState
                        WITH (UPDLOCK, HOLDLOCK)
                    WHERE Id = 1
                )
                BEGIN
                    INSERT INTO dbo.NodivraSetupState (Id)
                    VALUES (1);
                END;
                """;

            await using (var command =
                new SqlCommand(
                    insertSql,
                    connection,
                    transaction))
            {
                await command.ExecuteNonQueryAsync(
                    cancellationToken);
            }

            await transaction.CommitAsync(
                cancellationToken);
        }

        _logger.LogInformation(
            "NODIVRA database setup marker initialized.");

        // ==============================================
        // STEP 2 - CHECK EXISTING USERS TABLE
        // ==============================================

        // Deze SetupDatabaseService maakt zelf
        // dbo.Users niet aan.
        //
        // Daarom voeren we de gebruikersupgrade
        // alleen uit als de basistabel bestaat.

        var usersTableExists =
            await UsersTableExistsAsync(
                connection,
                cancellationToken);

        if (!usersTableExists)
        {
            _logger.LogWarning(
                "NODIVRA schema upgrade pending: " +
                "dbo.Users does not exist yet. " +
                "The base database schema must be " +
                "created before user upgrades can run.");

            return;
        }

        // ==============================================
        // STEP 3 - APPLY DATABASE UPGRADES
        // ==============================================

        _logger.LogInformation(
            "Checking NODIVRA database schema upgrades.");

        await NodivraSchemaUpgrader.ApplyAsync(
            connection,
            cancellationToken);

        _logger.LogInformation(
            "NODIVRA database schema upgrades completed.");
    }

    // ==================================================
    // CHECK IF USERS TABLE EXISTS
    // ==================================================

    private static async Task<bool> UsersTableExistsAsync(
        SqlConnection connection,
        CancellationToken cancellationToken)
    {
        const string sql = """
            SELECT CASE
                WHEN OBJECT_ID(
                    N'dbo.Users',
                    N'U'
                ) IS NOT NULL
                THEN 1
                ELSE 0
            END;
            """;

        await using var command =
            new SqlCommand(sql, connection);

        var result = Convert.ToInt32(
            await command.ExecuteScalarAsync(
                cancellationToken));

        return result == 1;
    }
}
