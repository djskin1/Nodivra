using Microsoft.Data.SqlClient;

namespace Nodivra.Infrastructure.Data;

public static class NodivraProfileSchemaUpgrader
{
    private const string MigrationId = "20261122_001_UserPreferredLanguage";

    internal static IEnumerable<string> RequiredMigrationIds =>
    [
        MigrationId,
        "20261127_002_UserDisplayNameMode"
    ];

    public static async Task ApplyAsync(SqlConnection connection, CancellationToken cancellationToken = default)
    {
        if (connection.State != System.Data.ConnectionState.Open)
        {
            throw new InvalidOperationException("The SQL connection must be open");
        }

        await using var transaction = (SqlTransaction)await connection.BeginTransactionAsync(cancellationToken);

        const string lockSql = """
            DECLARE @result int;

            EXEC @result = sys.sp_getapplock
                @Resource = N'Nodivra.Profile.Schema',
                @LockMode = N'Exclusive',
                @LockOwner = N'Transaction',
                @LockTimeout = 30000;

            SELECT @result;
            """;

        await using (var command = new SqlCommand(lockSql, connection, transaction))
        {
            var result = Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken));
            if (result < 0)
            {
                throw new InvalidOperationException("Unable to acquire the profile schema lock.");
            }
        }

        const string upgradeSql = """
            IF OBJECT_ID(
                N'dbo.Users', N'U') IS NULL
            BEGIN
                THROW 51001,
                    'dbo.Users does not exist.',
                    1;
            END;

            IF OBJECT_ID(
                N'dbo.NodivraSchemaMigrations', N'U'
            ) IS NULL
            BEGIN
                THROW 51002,
                    'NODIVRA migration history is missing.',
                    1;
            END;

            IF NOT EXISTS
            (
                SELECT 1
                FROM dbo.NodivraSchemaMigrations
                WHERE MigrationId = @migrationId
            )
            BEGIN
                IF COL_LENGTH(
                    N'dbo.Users',
                    N'PreferredLanguage'
                ) IS NULL
                BEGIN
                    ALTER TABLE dbo.Users
                    ADD PreferredLanguage
                        NVARCHAR(10) NULL;
                END;

                INSERT INTO dbo.NodivraSchemaMigrations
                    (MigrationId, AppliedUtc)
                VALUES
                    (@migrationId, SYSUTCDATETIME());
            END;

                        IF NOT EXISTS (
                SELECT 1
                FROM dbo.NodivraSchemaMigrations
                WHERE MigrationId = N'20261127_002_UserDisplayNameMode'
            )
            BEGIN
                IF COL_LENGTH(N'dbo.Users', N'DisplayNameMode') IS NULL
                BEGIN
                    ALTER TABLE dbo.Users
                    ADD DisplayNameMode NVARCHAR(10) NOT NULL
                        CONSTRAINT DF_NodivraUsers_DisplayNameMode
                        DEFAULT (N'UserName');
                END;

                INSERT INTO dbo.NodivraSchemaMigrations
                    (MigrationId, AppliedUtc)
                VALUES
                    (N'20261127_002_UserDisplayNameMode',
                     SYSUTCDATETIME());
            END;
            """;

        await using (var command = new SqlCommand(upgradeSql, connection, transaction))
        {
            command.Parameters.AddWithValue("@migrationId", MigrationId);
            await command.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
    }
}
