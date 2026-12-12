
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
        var connectionString = GetConnectionString()
            ?? throw new InvalidOperationException(
                "Nodivra database connection string is missing.");

        await NodivraDatabaseInitializer.InitializeAsync(
            connectionString,
            _logger,
            cancellationToken);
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
