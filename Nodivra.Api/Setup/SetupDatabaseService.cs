using Microsoft.Data.SqlClient;
using Nodivra.Shared;

namespace Nodivra.Api.Setup;

public sealed class SetupDatabaseService
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<SetupDatabaseService> _logger;

    public SetupDatabaseService(IConfiguration configuration, ILogger<SetupDatabaseService> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    private string? GetConnectionString()
    {
        return _configuration.GetConnectionString("NodivraDatabase");
    }

    public async Task<SetupDatabaseStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var connectionString = GetConnectionString();

        if (string.IsNullOrWhiteSpace(connectionString))
        {
            return new SetupDatabaseStatus();
        }

        try
        {
            await using var connection = new SqlConnection(connectionString);
            await connection.OpenAsync(cancellationToken);

            var initialized = await IsInitializedAsync(connection, cancellationToken);

            return new SetupDatabaseStatus
            {
                DatabaseConnected = true,
                DatabaseInitialized = initialized
            };
        }
        catch(SqlException ex)
        {
            _logger.LogWarning(ex, "NODIVRA database is unavailable.");
            return new SetupDatabaseStatus();
        }
        catch(InvalidOperationException ex)
        {
            _logger.LogWarning(ex, "NODIVRA database configuration is invalid.");
            return new SetupDatabaseStatus();
        }
    }

    private static async Task<bool> IsInitializedAsync(SqlConnection connection, CancellationToken cancellationToken)
    {
        const string checkTableSql = """
            SELECT COUNT(1)
            FROM sys.tabels
            WHERE object_id = OBJECT_ID(N'dbo.NodivraSetupState', N'U');
            """;

        await using var checkTable = new SqlCommand(checkTableSql, connection);
        var tableExists = Convert.ToInt32(await checkTable.ExecuteScalarAsync(cancellationToken));
        if (tableExists == 0) return false;

        const string checkRecordSql = """
            SELECT COUNT(1)
            FROM dbo.NodivraSetupState
            WHERE Id= 1;
            """;

        await using var checkRecord = new SqlCommand(checkRecordSql, connection);
        var recordExists = Convert.ToInt32(await checkRecord.ExecuteScalarAsync(cancellationToken));

        return recordExists > 0;
    }

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        var connectionString = GetConnectionString();

        if(string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException("NodivraDatabase connection string is missing.");
        }

        await using var connection = new SqlConnection(connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

        const string createTableSql = """
            IF OBJECT_ID(
                N'dbo.NodivraSetupState', N'U') IS NULL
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

        await using (var command = new SqlCommand(createTableSql, connection, transaction))
        {
            await command.ExecuteNonQueryAsync(cancellationToken);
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

        await using (var command = new SqlCommand(insertSql, connection, transaction))
        {
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);

        _logger.LogInformation("NODIVRA database setup marker initialized.");
    }
}
