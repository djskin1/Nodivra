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
    // Nieuwe upgrades onderaan toevoegen.
    // Bestaande upgrade-ID's nooit wijzigen.
    // ==================================================

    private sealed record SchemaMigration(
        string Id,
        string Sql);

    internal static IEnumerable<string> RequiredMigrationIds =>
    Migrations.Select(migration => migration.Id);

    private static readonly SchemaMigration[] Migrations =
    [
        // ==============================================
        // USERS CONTACT FIELDS
        // BESTAANDE MIGRATIE - ONGEWIJZIGD
        // ==============================================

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

        // ==============================================
        // MFA
        // BESTAANDE MIGRATIE - ONGEWIJZIGD
        // ==============================================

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

        // ==============================================
        // PASSKEYS
        // NIEUWE MIGRATIE
        // ==============================================

        new(
            "20261127_005_UserPasskeys",
            """
            IF OBJECT_ID(N'dbo.UserPasskeys', N'U') IS NULL
            BEGIN
                CREATE TABLE dbo.UserPasskeys
                (
                    Id uniqueidentifier NOT NULL,

                    UserId uniqueidentifier NOT NULL,

                    CredentialId varbinary(1024) NOT NULL,

                    PublicKey varbinary(max) NOT NULL,

                    UserHandle varbinary(16) NOT NULL,

                    SignCount bigint NOT NULL
                        CONSTRAINT DF_UserPasskeys_SignCount
                        DEFAULT (0),

                    Name nvarchar(100) NOT NULL,

                    CreatedUtc datetimeoffset NOT NULL,

                    LastUsedUtc datetimeoffset NULL,

                    IsBackupEligible bit NOT NULL
                        CONSTRAINT DF_UserPasskeys_BackupEligible
                        DEFAULT (0),

                    IsBackedUp bit NOT NULL
                        CONSTRAINT DF_UserPasskeys_BackedUp
                        DEFAULT (0),

                    CONSTRAINT PK_UserPasskeys
                        PRIMARY KEY (Id),

                    CONSTRAINT FK_UserPasskeys_Users
                        FOREIGN KEY (UserId)
                        REFERENCES dbo.Users(Id)
                        ON DELETE CASCADE
                );
            END;

            IF NOT EXISTS
            (
                SELECT 1
                FROM sys.indexes
                WHERE object_id = OBJECT_ID(N'dbo.UserPasskeys')
                  AND name = N'UX_UserPasskeys_CredentialId'
            )
            BEGIN
                CREATE UNIQUE INDEX UX_UserPasskeys_CredentialId
                    ON dbo.UserPasskeys(CredentialId);
            END;

            IF NOT EXISTS
            (
                SELECT 1
                FROM sys.indexes
                WHERE object_id = OBJECT_ID(N'dbo.UserPasskeys')
                  AND name = N'IX_UserPasskeys_UserId'
            )
            BEGIN
                CREATE INDEX IX_UserPasskeys_UserId
                    ON dbo.UserPasskeys(UserId);
            END;
            """),

        // ==============================================
        // Default Language
        // ==============================================

        new(
            "20261129_001_AppDefaultLanguage",
            """
            IF OBJECT_ID(
                N'dbo.NodivraAppSettings',
                N'U'
            ) IS NULL
            BEGIN
                CREATE TABLE dbo.NodivraAppSettings
                (
                    Id int NOT NULL
                        CONSTRAINT PK_NodivraAppSettings
                        PRIMARY KEY,

                    DefaultLanguage nvarchar(10) NOT NULL,

                    UpdatedUtc datetimeoffset NOT NULL,

                    CONSTRAINT CK_NodivraAppSettings_Id
                        CHECK (Id = 1),

                    CONSTRAINT CK_NodivraAppSettings_Language
                        CHECK (
                            DefaultLanguage IN
                                (N'nl-NL', N'en-US')
                        )
                );
            END;

            IF NOT EXISTS
            (
                SELECT 1
                FROM dbo.NodivraAppSettings
                WHERE Id = 1
            )
            BEGIN
                INSERT INTO dbo.NodivraAppSettings
                (
                    Id,
                    DefaultLanguage,
                    UpdatedUtc
                )
                VALUES
                (
                    1,
                    N'nl-NL',
                    SYSDATETIMEOFFSET()
                );
            END;
            """),

        // ==============================================
        // Security view
        // ==============================================

        
        new(
            "20261129_002_SecurityAuditEvents",
            """
            IF OBJECT_ID(
                N'dbo.SecurityAuditEvents',
                N'U'
            ) IS NULL
            BEGIN
                CREATE TABLE dbo.SecurityAuditEvents
                (
                    Id uniqueidentifier NOT NULL
                        CONSTRAINT PK_SecurityAuditEvents
                        PRIMARY KEY,

                    OccurredUtc datetimeoffset NOT NULL,

                    ActorUserId uniqueidentifier NULL,

                    ActorName nvarchar(100) NULL,

                    EventCode nvarchar(100) NOT NULL,

                    Outcome nvarchar(20) NOT NULL,

                    TargetType nvarchar(50) NULL,

                    TargetId nvarchar(100) NULL,

                    IpAddress nvarchar(64) NULL
                );
            END;

            IF NOT EXISTS
            (
                SELECT 1 FROM sys.indexes
                WHERE object_id =
                    OBJECT_ID(N'dbo.SecurityAuditEvents')
                  AND name = N'IX_SecurityAuditEvents_OccurredUtc'
            )
            BEGIN
                CREATE INDEX IX_SecurityAuditEvents_OccurredUtc
                ON dbo.SecurityAuditEvents(OccurredUtc DESC);
            END;

            IF NOT EXISTS
            (
                SELECT 1 FROM sys.indexes
                WHERE object_id =
                    OBJECT_ID(N'dbo.SecurityAuditEvents')
                  AND name = N'IX_SecurityAuditEvents_ActorUserId'
            )
            BEGIN
                CREATE INDEX IX_SecurityAuditEvents_ActorUserId
                ON dbo.SecurityAuditEvents(ActorUserId, OccurredUtc DESC);
            END;
            """),

        // ==============================================
        // OPTIONAL MICROSOFT 365 MODULE
        //
        // No changes to dbo.Users or local login.
        // ==============================================

        new(
            "20261129_005_M365Standalone",
            """
            IF OBJECT_ID(
                N'dbo.NodivraM365Connections',
                N'U'
            ) IS NULL
            BEGIN
                CREATE TABLE dbo.NodivraM365Connections
                (
                    Id int NOT NULL
                        CONSTRAINT PK_NodivraM365Connections
                        PRIMARY KEY,

                    IsEnabled bit NOT NULL
                        CONSTRAINT DF_NodivraM365_IsEnabled
                        DEFAULT (0),

                    TenantId uniqueidentifier NULL,
                    ClientId uniqueidentifier NULL,

                    SecretProtected nvarchar(max) NULL,

                    UpdatedUtc datetimeoffset NOT NULL,
                    LastSyncUtc datetimeoffset NULL,

                    CONSTRAINT CK_NodivraM365Connections_Id
                        CHECK (Id = 1)
                );
            END;

            IF NOT EXISTS
            (
                SELECT 1
                FROM dbo.NodivraM365Connections
                WHERE Id = 1
            )
            BEGIN
                INSERT INTO dbo.NodivraM365Connections
                (
                    Id,
                    IsEnabled,
                    UpdatedUtc
                )
                VALUES
                (
                    1,
                    0,
                    SYSUTCDATETIME()
                );
            END;

            IF OBJECT_ID(
                N'dbo.NodivraM365DirectoryUsers',
                N'U'
            ) IS NULL
            BEGIN
                CREATE TABLE dbo.NodivraM365DirectoryUsers
                (
                    TenantId uniqueidentifier NOT NULL,
                    ObjectId uniqueidentifier NOT NULL,

                    UserPrincipalName nvarchar(256) NOT NULL,
                    Email nvarchar(254) NULL,

                    FirstName nvarchar(100) NULL,
                    LastName nvarchar(100) NULL,

                    LastSyncedUtc datetimeoffset NOT NULL,

                    CONSTRAINT PK_NodivraM365DirectoryUsers
                        PRIMARY KEY (TenantId, ObjectId)
                );
            END;
            """),

         // ==============================================
        // AGENT ENROLLMENT AND AUTHENTICATION
        // ==============================================

        new(
            "20261212_001_AgentEnrollment",
            """
            IF OBJECT_ID(N'dbo.NodivraAgents', N'U') IS NULL
            BEGIN
                CREATE TABLE dbo.NodivraAgents
                (
                    ComputerName nvarchar(63)
                        COLLATE Latin1_General_100_BIN2
                        NOT NULL PRIMARY KEY,

                    AgentId uniqueidentifier NULL,
                    KeyHash binary(64) NULL,

                    EnrollmentHash binary(32) NULL,
                    EnrollmentExpiresUtc datetime2(0) NULL,

                    IsActive bit NOT NULL DEFAULT (1),
                    RegisteredUtc datetime2(0) NULL
                );

                CREATE UNIQUE INDEX IX_NodivraAgents_AgentId
                    ON dbo.NodivraAgents (AgentId)
                    WHERE AgentId IS NOT NULL;
           
            END;
            """),

        // ==============================================
        // POST-QUANTUM AGENT ENROLLMENT
        // ==============================================

        new(
            "20261214_001_AgentPqcEnrollment",
            """
            IF COL_LENGTH(
                N'dbo.NodivraAgents',
                N'PqcPublicKey') IS NULL
            BEGIN
                ALTER TABLE dbo.NodivraAgents
                ADD PqcPublicKey varbinary(1952) NULL;
            END;

            IF COL_LENGTH(
                N'dbo.NodivraAgents',
                N'PqcKeyId') IS NULL
            BEGIN
                ALTER TABLE dbo.NodivraAgents
                ADD PqcKeyId binary(32) NULL;
            END;

            IF COL_LENGTH(
                N'dbo.NodivraAgents',
                N'PqcKeyRegisteredUtc') IS NULL
            BEGIN
                ALTER TABLE dbo.NodivraAgents
                ADD PqcKeyRegisteredUtc datetime2(0) NULL;
            END;

            IF NOT EXISTS
            (
                SELECT 1
                FROM sys.indexes
                WHERE object_id =
                    OBJECT_ID(N'dbo.NodivraAgents')
                  AND name = N'UX_NodivraAgents_PqcKeyId'
            )
            BEGIN
                EXEC(N'
                    CREATE UNIQUE INDEX
                        UX_NodivraAgents_PqcKeyId
                    ON dbo.NodivraAgents (PqcKeyId)
                    WHERE PqcKeyId IS NOT NULL;
                ');
            END;
            """),

        // ==============================================
        // POST-QUANTUM AGENT REPLAY PROTECTION
        // ==============================================

        new(
            "20261214_002_AgentPqcReplayProtection",
            """
            IF OBJECT_ID(
                N'dbo.NodivraAgentReplayNonces',
                N'U'
            ) IS NULL
            BEGIN
                CREATE TABLE dbo.NodivraAgentReplayNonces
                (
                    AgentId uniqueidentifier NOT NULL,

                    Nonce binary(16) NOT NULL,

                    ExpiresUnix bigint NOT NULL,

                    CONSTRAINT PK_NodivraAgentReplayNonces
                        PRIMARY KEY (AgentId, Nonce)
                );

                CREATE INDEX
                    IX_NodivraAgentReplayNonces_Expires
                ON dbo.NodivraAgentReplayNonces
                    (AgentId, ExpiresUnix);
            END;
            """),

        // ==============================================
        // POST-QUANTUM AGENT KEY ROTATION
        // ==============================================

        new(
            "20261214_003_AgentPqcKeyRotation",
            """
            IF OBJECT_ID(
                N'dbo.NodivraAgentPqcRotations',
                N'U'
            ) IS NULL
            BEGIN
                CREATE TABLE dbo.NodivraAgentPqcRotations
                (
                    AgentId uniqueidentifier NOT NULL,

                    OldKeyId binary(32) NOT NULL,

                    NewKeyId binary(32) NOT NULL,

                    OldPublicKey varbinary(1952) NOT NULL,

                    RotatedUtc datetime2(0) NOT NULL
                        DEFAULT SYSUTCDATETIME(),

                    CONSTRAINT PK_NodivraAgentPqcRotations
                        PRIMARY KEY (AgentId, OldKeyId),

                    CONSTRAINT UQ_NodivraAgentPqcRotations_NewKey
                        UNIQUE (AgentId, NewKeyId)
                );
            END;
            """),

         // ==============================================
        // AGENT REVOCATION AND SECURE RECOVERY
        // ==============================================

        new(
            "20261214_004_AgentPqcRecovery",
            """
            IF COL_LENGTH(
                N'dbo.NodivraAgents',
                N'RecoveryHash') IS NULL
            BEGIN
                ALTER TABLE dbo.NodivraAgents
                ADD RecoveryHash binary(32) NULL;
            END;

            IF COL_LENGTH(
                N'dbo.NodivraAgents',
                N'RecoveryExpiresUtc') IS NULL
            BEGIN
                ALTER TABLE dbo.NodivraAgents
                ADD RecoveryExpiresUtc datetime2(0) NULL;
            END;

            IF COL_LENGTH(
                N'dbo.NodivraAgents',
                N'RecoveryCompletedHash') IS NULL
            BEGIN
                ALTER TABLE dbo.NodivraAgents
                ADD RecoveryCompletedHash binary(32) NULL;
            END;

            IF OBJECT_ID(
                N'dbo.NodivraAgentRetiredIdentities',
                N'U'
            ) IS NULL
            BEGIN
                CREATE TABLE dbo.NodivraAgentRetiredIdentities
                (
                    AgentId uniqueidentifier NOT NULL,

                    ComputerName nvarchar(63) NOT NULL,

                    PqcKeyId binary(32) NULL,

                    RetiredUtc datetime2(0) NOT NULL
                        DEFAULT SYSUTCDATETIME(),

                    CONSTRAINT
                        PK_NodivraAgentRetiredIdentities
                        PRIMARY KEY (AgentId)
                );

                CREATE INDEX
                    IX_NodivraAgentRetiredIdentities_PqcKeyId

                ON dbo.NodivraAgentRetiredIdentities
                    (PqcKeyId);
            END;
            """),

         // ==============================================
        // AGENT SECURITY PAGE PERMISSION
        // ==============================================

        new(
            "20261214_005_AgentSecurityPermission",
            """
            IF NOT EXISTS
            (
                SELECT 1
                FROM dbo.Permissions

                WHERE Code =
                    N'pages.devices.agentsecurity.view'
            )
            BEGIN
                INSERT INTO dbo.Permissions
                (
                    Id,
                    Code
                )
                VALUES
                (
                    NEWID(),
                    N'pages.devices.agentsecurity.view'
                );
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

            // Prevent simultaneous schema upgrades.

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

            // Base installer must already have created Users.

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

            // ==========================================
            // MIGRATION HISTORY
            // ==========================================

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

            // ==========================================
            // APPLY MISSING MIGRATIONS
            // ==========================================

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

            // Everything succeeds or everything rolls back.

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

    // ==================================================
    // SQL PARAMETER HELPER
    // ==================================================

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
