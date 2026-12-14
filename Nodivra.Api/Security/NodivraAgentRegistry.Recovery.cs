
using System.Data;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Security;
using Nodivra.Shared;

namespace Nodivra.Api.Security;

public sealed partial class NodivraAgentRegistry
{
    // ==================================================
    // GET AGENT SECURITY STATE
    // ==================================================

    public async Task<AgentSecurityState?>
        GetSecurityStateAsync(
            string computerName,
            CancellationToken cancellationToken)
    {
        var name = NormalizeName(computerName);

        if (name is null)
            return null;

        await using var connection =
            CreateConnection();

        await connection.OpenAsync(cancellationToken);

        await using var command = new SqlCommand(
            """
            SELECT
                AgentId,
                ComputerName,
                IsActive,
                PqcKeyId,

                CAST(
                    CASE
                        WHEN RecoveryHash IS NOT NULL
                         AND RecoveryExpiresUtc >
                             SYSUTCDATETIME()
                        THEN 1
                        ELSE 0
                    END
                AS bit) AS RecoveryPending

            FROM dbo.NodivraAgents

            WHERE ComputerName = @name
              AND AgentId IS NOT NULL;
            """,
            connection);

        command.Parameters.Add(
            "@name",
            SqlDbType.NVarChar,
            63).Value = name;

        await using var reader =
            await command.ExecuteReaderAsync(
                cancellationToken);

        if (!await reader.ReadAsync(
                cancellationToken))
        {
            return null;
        }

        return new AgentSecurityState(
            reader.GetGuid(0),
            reader.GetString(1),
            reader.GetBoolean(2),

            reader.IsDBNull(3)
                ? null
                : Convert.ToHexString(
                    (byte[])reader.GetValue(3)),

            reader.GetBoolean(4));
    }

    // ==================================================
    // REVOKE AGENT
    // ==================================================

    public async Task<bool> RevokeAsync(
        string computerName,
        Guid expectedAgentId,
        ClaimsPrincipal actor,
        string? ipAddress,
        NodivraAuditService audit,
        CancellationToken cancellationToken)
    {
        var name = NormalizeName(computerName);

        if (name is null ||
            expectedAgentId == Guid.Empty)
        {
            return false;
        }

        await using var transaction =
            await _database.Database
                .BeginTransactionAsync(
                    cancellationToken);

        var affected =
            await _database.Database
                .ExecuteSqlInterpolatedAsync(
                    $"""
                    UPDATE dbo.NodivraAgents

                    SET IsActive = 0,

                        EnrollmentHash = NULL,
                        EnrollmentExpiresUtc = NULL,

                        RecoveryHash = NULL,
                        RecoveryExpiresUtc = NULL,

                        RecoveryCompletedHash = NULL

                    WHERE ComputerName = {name}

                      AND AgentId = {expectedAgentId}

                      AND IsActive = 1;
                    """,
                    cancellationToken);

        if (affected != 1)
            return false;

        await audit.WriteAsync(
            actor,
            "Agent.Security.Revoked",
            "Success",
            "Agent",
            name,
            ipAddress,
            cancellationToken);

        await transaction.CommitAsync(
            cancellationToken);

        _logger.LogWarning(
            "NODIVRA SECURITY | Agent revoked | " +
            "Computer: {Computer} | AgentId: {AgentId}",
            name,
            expectedAgentId);

        return true;
    }

    // ==================================================
    // ISSUE ONE-TIME RECOVERY TOKEN
    // ==================================================

    public async Task<AgentRecoveryGrant?>
        IssueRecoveryTokenAsync(
            string computerName,
            Guid expectedAgentId,
            ClaimsPrincipal actor,
            string? ipAddress,
            NodivraAuditService audit,
            CancellationToken cancellationToken)
    {
        var name = NormalizeName(computerName);

        if (name is null ||
            expectedAgentId == Guid.Empty)
        {
            return null;
        }

        var token =
            RandomNumberGenerator.GetBytes(
                NodivraAgentRecoveryProtocol.TokenSize);

        try
        {
            var tokenHash =
                SHA256.HashData(token);

            var lifetime =
                NodivraAgentRecoveryProtocol
                    .TokenLifetimeMinutes;

            await using var transaction =
                await _database.Database
                    .BeginTransactionAsync(
                        cancellationToken);

            var affected =
                await _database.Database
                    .ExecuteSqlInterpolatedAsync(
                        $"""
                        UPDATE dbo.NodivraAgents

                        SET RecoveryHash = {tokenHash},

                            RecoveryExpiresUtc =
                                DATEADD(
                                    MINUTE,
                                    {lifetime},
                                    SYSUTCDATETIME()),

                            RecoveryCompletedHash = NULL

                        WHERE ComputerName = {name}

                          AND AgentId = {expectedAgentId}

                          AND IsActive = 0;
                        """,
                        cancellationToken);

            if (affected != 1)
                return null;

            await audit.WriteAsync(
                actor,
                "Agent.Security.RecoveryAuthorized",
                "Success",
                "Agent",
                name,
                ipAddress,
                cancellationToken);

            await transaction.CommitAsync(
                cancellationToken);

            return new AgentRecoveryGrant(
                name,
                Convert.ToHexString(token),
                lifetime);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(token);
        }
    }

    // ==================================================
    // RECOVER AGENT WITH NEW IDENTITY
    // ==================================================

    public async Task<bool> RecoverAsync(
        AgentEnrollmentRequest request,
        CancellationToken cancellationToken)
    {
        var name =
            NormalizeName(request.ComputerName);

        var recoveryHash =
            HashKey(request.EnrollmentToken, 32);

        var newCredentialHash =
            HashKey(request.AgentKey, 64);

        if (name is null ||
            request.AgentId == Guid.Empty ||
            recoveryHash is null ||
            newCredentialHash is null)
        {
            return false;
        }

        if (!VerifyPqcEnrollment(request))
            return false;

        if (request.PqcPublicKey is not
            {
                Length:
                    NodivraAgentPqcProtocol.PublicKeySize
            })
        {
            return false;
        }

        var publicKey =
            request.PqcPublicKey;

        var keyId =
            SHA256.HashData(publicKey);

        await using var connection =
            CreateConnection();

        await connection.OpenAsync(
            cancellationToken);

        await using var transaction =
            (SqlTransaction)
                await connection.BeginTransactionAsync(
                    IsolationLevel.Serializable,
                    cancellationToken);

        await using var command = new SqlCommand(
            """
            SET NOCOUNT ON;

            UPDATE dbo.NodivraAgents

            SET AgentId = @newAgentId,

                KeyHash = @newCredentialHash,

                PqcPublicKey = @publicKey,
                PqcKeyId = @keyId,

                PqcKeyRegisteredUtc =
                    SYSUTCDATETIME(),

                RegisteredUtc =
                    SYSUTCDATETIME(),

                IsActive = 1,

                EnrollmentHash = NULL,
                EnrollmentExpiresUtc = NULL,

                RecoveryCompletedHash = @recoveryHash,

                RecoveryHash = NULL,
                RecoveryExpiresUtc = NULL

            OUTPUT
                deleted.AgentId,
                deleted.ComputerName,
                deleted.PqcKeyId

            INTO dbo.NodivraAgentRetiredIdentities
            (
                AgentId,
                ComputerName,
                PqcKeyId
            )

            WHERE ComputerName = @name

              AND IsActive = 0

              AND AgentId IS NOT NULL
              AND AgentId <> @newAgentId

              AND RecoveryHash = @recoveryHash

              AND RecoveryExpiresUtc >
                  SYSUTCDATETIME()

              AND
              (
                  KeyHash IS NULL
                  OR KeyHash <> @newCredentialHash
              )

              AND
              (
                  PqcKeyId IS NULL
                  OR PqcKeyId <> @keyId
              )

              AND NOT EXISTS
              (
                  SELECT 1
                  FROM dbo.NodivraAgentRetiredIdentities

                  WHERE AgentId = @newAgentId
                     OR PqcKeyId = @keyId
              )

              AND NOT EXISTS
              (
                  SELECT 1
                  FROM dbo.NodivraAgentPqcRotations

                  WHERE OldKeyId = @keyId
              );

            DECLARE @changed int = @@ROWCOUNT;

            IF @changed = 1
            BEGIN

                INSERT INTO dbo.SecurityAuditEvents
                (
                    Id,
                    OccurredUtc,
                    EventCode,
                    Outcome,
                    TargetType,
                    TargetId
                )
                VALUES
                (
                    NEWID(),
                    SYSDATETIMEOFFSET(),
                    N'Agent.Security.Recovered',
                    N'Success',
                    N'Agent',
                    @name
                );

                SELECT 1;
            END
            ELSE
            BEGIN

                -- A completed recovery can be confirmed
                -- again without changing the identity.

                SELECT CASE
                    WHEN EXISTS
                    (
                        SELECT 1
                        FROM dbo.NodivraAgents

                        WHERE ComputerName = @name

                          AND AgentId = @newAgentId

                          AND IsActive = 1

                          AND KeyHash =
                              @newCredentialHash

                          AND PqcKeyId = @keyId

                          AND PqcPublicKey =
                              @publicKey

                          AND RecoveryCompletedHash =
                              @recoveryHash
                    )
                    THEN 1
                    ELSE 0
                END;
            END;
            """,
            connection,
            transaction);

        command.Parameters.Add(
            "@name",
            SqlDbType.NVarChar,
            63).Value = name;

        command.Parameters.Add(
            "@newAgentId",
            SqlDbType.UniqueIdentifier)
            .Value = request.AgentId;

        command.Parameters.Add(
            "@newCredentialHash",
            SqlDbType.Binary,
            64).Value = newCredentialHash;

        command.Parameters.Add(
            "@recoveryHash",
            SqlDbType.Binary,
            32).Value = recoveryHash;

        command.Parameters.Add(
            "@keyId",
            SqlDbType.Binary,
            32).Value = keyId;

        command.Parameters.Add(
            "@publicKey",
            SqlDbType.VarBinary,
            NodivraAgentPqcProtocol.PublicKeySize)
            .Value = publicKey;

        try
        {
            var accepted = Convert.ToInt32(
                await command.ExecuteScalarAsync(
                    cancellationToken)) == 1;

            if (!accepted)
                return false;

            await transaction.CommitAsync(
                cancellationToken);

            _logger.LogInformation(
                "NODIVRA PQC | AGENT RECOVERY SUCCESS | " +
                "Computer: {Computer} | " +
                "AgentId: {AgentId} | KeyId: {KeyId}",
                name,
                request.AgentId,
                Convert.ToHexString(keyId));

            return true;
        }
        catch (SqlException ex)
            when (ex.Number is 2601 or 2627)
        {
            return false;
        }
    }
}