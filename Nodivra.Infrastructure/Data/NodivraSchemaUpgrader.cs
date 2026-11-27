
using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;

namespace Nodivra.Infrastructure.Data;

/// <summary>
/// Beheert versiegebonden SQL Server schema-upgrades.
///
/// Aanroepen vanuit de bestaande NODIVRA-webinstaller,
/// nadat de database en de basistabellen bestaan.
///
/// Een voltooide upgrade wordt niet opnieuw uitgevoerd.
/// Alle wijzigingen per upgrade zijn transactioneel.
/// </summary>
public static class NodivraSchemaUpgrader
{
    // ==================================================
    // DATABASE MIGRATIONS
    //
    // Nieuwe upgrades later onderaan toevoegen.
    // Bestaande upgrade-ID's nooit wijzigen.
    // ==================================================

    private sealed record SchemaMigration(
        string Id,
        string Sql);

    private static readonly SchemaMigration[] Migrations =
    [
        new(
            "20261120_001_UsersContactFields",
            """
            IF COL_LENGTH(N'dbo.Users', N'Email') IS NULL
               AND COL_LENGTH(N'dbo.Users', N'EmailAddress') IS NULL
            BEGIN
                ALTER TABLE [dbo].[Users]
                ADD [Email] nvarchar(254) NULL;
            END;

            IF COL_LENGTH(N'dbo.Users', N'FirstName') IS NULL
               AND COL_LENGTH(N'dbo.Users', N'GivenName') IS NULL
            BEGIN
                ALTER TABLE [dbo].[Users]
                ADD [FirstName] nvarchar(100) NULL;
            END;

            IF COL_LENGTH(N'dbo.Users', N'LastName') IS NULL
               AND COL_LENGTH(N'dbo.Users', N'Surname') IS NULL
            BEGIN
                ALTER TABLE [dbo].[Users]
                ADD [LastName] nvarchar(100) NULL;
            END;
            """),

        new(
    "20261127_003_UserMfa",
    """
    IF OBJECT_ID(N'dbo.UserMfa', N'U') IS NULL
    BEGIN
        CREATE TABLE dbo.UserMfa
        (
            UserId uniqueidentifier NOT NULL PRIMARY KEY,

            SecretProtected nvarchar(max) NULL,

            PendingSecretProtected nvarchar(max) NULL,

            PendingExpiresUtc datetimeoffset NULL,

            EnabledUtc datetimeoffset NULL,

            LastAcceptedTimeStep bigint NULL,

            CONSTRAINT FK_UserMfa_Users
                FOREIGN KEY (UserId)
                REFERENCES dbo.Users(Id)
                ON DELETE CASCADE
        );
    END;

    IF OBJECT_ID(
        N'dbo.UserMfaRecoveryCode', N'U'
    ) IS NULL
    BEGIN
        CREATE TABLE dbo.UserMfaRecoveryCode
        (
            UserId uniqueidentifier NOT NULL,

            CodeHash nvarchar(64) NOT NULL,

            CONSTRAINT PK_UserMfaRecoveryCode
                PRIMARY KEY (UserId, CodeHash),

            CONSTRAINT FK_UserMfaRecoveryCode_UserMfa
                FOREIGN KEY (UserId)
                REFERENCES dbo.UserMfa(UserId)
                ON DELETE CASCADE
        );
    END;

    IF OBJECT_ID(
        N'dbo.UserMfaLoginChallenge', N'U'
    ) IS NULL
    BEGIN
        CREATE TABLE dbo.UserMfaLoginChallenge
        (
            Id uniqueidentifier NOT NULL PRIMARY KEY,

            UserId uniqueidentifier NOT NULL,

            ExpiresUtc datetimeoffset NOT NULL,

            AttemptsRemaining int NOT NULL,

            UsedUtc datetimeoffset NULL,

            CONSTRAINT FK_UserMfaLoginChallenge_Users
                FOREIGN KEY (UserId)
                REFERENCES dbo.Users(Id)
                ON DELETE CASCADE
        );

        CREATE INDEX IX_UserMfaLoginChallenge_Expires
            ON dbo.UserMfaLoginChallenge(ExpiresUtc);
    END;
    """),

    new(
    "20261127_004_AgentSecurity",
    """
    -- ==========================================
    -- AGENT CREDENTIALS TABLE
    -- ==========================================

    IF OBJECT_ID(N'dbo.AgentCredentials', N'U') IS NULL
    BEGIN
        EXEC(N'
            CREATE TABLE dbo.AgentCredentials
            (
                Id uniqueidentifier NOT NULL
                    CONSTRAINT PK_AgentCredentials
                    PRIMARY KEY,

                Name nvarchar(100) NOT NULL,

                TokenHash nvarchar(64) NOT NULL,

                CreatedUtc datetimeoffset NOT NULL,

                RevokedUtc datetimeoffset NULL
            );
        ');
    END;

    -- ==========================================
    -- AGENT TOKEN HASH INDEX
    -- ==========================================

    IF NOT EXISTS
    (
        SELECT 1
        FROM sys.indexes
        WHERE object_id = OBJECT_ID(N'dbo.AgentCredentials')
          AND name = N'UX_AgentCredentials_TokenHash'
    )
    BEGIN
        EXEC(N'
            CREATE UNIQUE INDEX
                UX_AgentCredentials_TokenHash
            ON dbo.AgentCredentials(TokenHash);
        ');
    END;

    -- ==========================================
    -- VERIFY EXISTING DEVICES TABLE
    -- ==========================================

    IF OBJECT_ID(N'dbo.Devices', N'U') IS NULL
    BEGIN
        THROW 51004,
            'Devices table is missing.',
            1;
    END;

    -- ==========================================
    -- ADD AGENT ID COLUMN
    -- ==========================================

    IF COL_LENGTH(N'dbo.Devices', N'AgentId') IS NULL
    BEGIN
        EXEC(N'
            ALTER TABLE dbo.Devices
            ADD AgentId uniqueidentifier NULL;
        ');
    END;

    -- ==========================================
    -- AGENT FOREIGN KEY
    -- ==========================================

    IF NOT EXISTS
    (
        SELECT 1
        FROM sys.foreign_keys
        WHERE name = N'FK_Devices_AgentCredentials'
          AND parent_object_id = OBJECT_ID(N'dbo.Devices')
    )
    BEGIN
        EXEC(N'
            ALTER TABLE dbo.Devices
            ADD CONSTRAINT FK_Devices_AgentCredentials
            FOREIGN KEY (AgentId)
            REFERENCES dbo.AgentCredentials(Id);
        ');
    END;

    -- ==========================================
    -- UNIQUE DEVICE AGENT ID INDEX
    -- ==========================================

    IF NOT EXISTS
    (
        SELECT 1
        FROM sys.indexes
        WHERE object_id = OBJECT_ID(N'dbo.Devices')
          AND name = N'UX_Devices_AgentId'
    )
    BEGIN
        EXEC(N'
            CREATE UNIQUE INDEX UX_Devices_AgentId
            ON dbo.Devices(AgentId)
            WHERE AgentId IS NOT NULL;
        ');
    END;
    """)

    ];

    // ==================================================
    // APPLY USING EXISTING EF CORE DBCONTEXT
    // ==================================================

    public static Task ApplyAsync(
        NodivraDbContext database,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(database);

        return ApplyAsync(
            database.Database.GetDbConnection(),
            cancellationToken);
    }

    // ==================================================
    // APPLY USING INSTALLER DATABASE CONNECTION
    // ==================================================

    public static async Task ApplyAsync(
        DbConnection connection,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);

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

            // Prevent two installer instances from
            // upgrading the same database simultaneously.

            await ExecuteAsync(
                connection,
                transaction,
                """
                DECLARE @result int;

                EXEC @result = sys.sp_getapplock
                    @Resource = N'Nodivra.SchemaUpgrades',
                    @LockMode = N'Exclusive',
                    @LockOwner = N'Transaction',
                    @LockTimeout = 30000;

                IF @result < 0
                BEGIN
                    THROW 51001,
                        'Unable to acquire NODIVRA schema lock.',
                        1;
                END;
                """,
                cancellationToken);

            // The existing installer creates the base schema.
            // Never silently create a second Users table.

            await ExecuteAsync(
                connection,
                transaction,
                """
                IF OBJECT_ID(N'dbo.Users', N'U') IS NULL
                BEGIN
                    THROW 51002,
                        'dbo.Users is missing. Run the base installer first.',
                        1;
                END;
                """,
                cancellationToken);

            // Version tracking table.

            await ExecuteAsync(
                connection,
                transaction,
                """
                IF OBJECT_ID(
                    N'dbo.NodivraSchemaMigrations',
                    N'U'
                ) IS NULL
                BEGIN
                    CREATE TABLE
                        [dbo].[NodivraSchemaMigrations]
                    (
                        [MigrationId] nvarchar(150) NOT NULL,
                        [AppliedUtc] datetime2(0) NOT NULL
                            CONSTRAINT
                                [DF_NodivraSchemaMigrations_AppliedUtc]
                            DEFAULT SYSUTCDATETIME(),

                        CONSTRAINT
                            [PK_NodivraSchemaMigrations]
                            PRIMARY KEY ([MigrationId])
                    );
                END;
                """,
                cancellationToken);

            // Apply missing migrations in their defined order.

            foreach (var migration in Migrations)
            {
                if (await HasMigrationAsync(
                        connection,
                        transaction,
                        migration.Id,
                        cancellationToken))
                {
                    continue;
                }

                await ExecuteAsync(
                    connection,
                    transaction,
                    migration.Sql,
                    cancellationToken);

                using var record = connection.CreateCommand();

                record.Transaction = transaction;

                record.CommandText = """
                    INSERT INTO
                        [dbo].[NodivraSchemaMigrations]
                            ([MigrationId])
                    VALUES
                        (@migrationId);
                    """;

                AddParameter(
                    record,
                    "@migrationId",
                    migration.Id);

                await record.ExecuteNonQueryAsync(
                    cancellationToken);
            }

            // Commit only after every upgrade succeeds.

            await transaction.CommitAsync(cancellationToken);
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
    // CHECK MIGRATION HISTORY
    // ==================================================

    private static async Task<bool> HasMigrationAsync(
        DbConnection connection,
        DbTransaction transaction,
        string migrationId,
        CancellationToken cancellationToken)
    {
        using var command = connection.CreateCommand();

        command.Transaction = transaction;

        command.CommandText = """
            SELECT COUNT(1)
            FROM [dbo].[NodivraSchemaMigrations]
            WHERE [MigrationId] = @migrationId;
            """;

        AddParameter(
            command,
            "@migrationId",
            migrationId);

        var result = await command.ExecuteScalarAsync(
            cancellationToken);

        return Convert.ToInt32(result) > 0;
    }

    // ==================================================
    // EXECUTE MIGRATION SQL
    // ==================================================

    private static async Task ExecuteAsync(
        DbConnection connection,
        DbTransaction transaction,
        string sql,
        CancellationToken cancellationToken)
    {
        using var command = connection.CreateCommand();

        command.Transaction = transaction;
        command.CommandText = sql;
        command.CommandTimeout = 120;

        await command.ExecuteNonQueryAsync(
            cancellationToken);
    }

    private static void AddParameter(
        DbCommand command,
        string name,
        object value)
    {
        var parameter = command.CreateParameter();

        parameter.ParameterName = name;
        parameter.Value = value;

        command.Parameters.Add(parameter);
    }
}
