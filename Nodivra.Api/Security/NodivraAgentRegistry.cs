
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Shared;
using System.Data;
using System.Security.Cryptography;

namespace Nodivra.Api.Security;

public sealed partial class NodivraAgentRegistry
{
    private readonly NodivraDbContext _database;

    private readonly ILogger<NodivraAgentRegistry>
        _logger;

    public NodivraAgentRegistry(
        NodivraDbContext database,
        ILogger<NodivraAgentRegistry> logger)
    {
        _database = database;
        _logger = logger;
    }

    private SqlConnection CreateConnection()
    {
        return new SqlConnection(
            _database.Database.GetConnectionString()
            ?? throw new InvalidOperationException(
                "Nodivra database connection is missing."));
    }

    public static string? NormalizeName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return null;

        name = name.Trim().ToUpperInvariant();

        if (name.Length > 63 ||
            name.Any(c =>
                !char.IsAsciiLetterOrDigit(c) && c != '-'))
        {
            return null;
        }

        return name;
    }

    private static byte[]? HashKey(
        string? value,
        int requiredBytes)
    {
        if (value is null ||
            value.Length != requiredBytes * 2)
        {
            return null;
        }

        byte[] bytes;

        try
        {
            bytes = Convert.FromHexString(value);
        }
        catch (FormatException)
        {
            return null;
        }

        try
        {
            return requiredBytes == 64
                ? SHA512.HashData(bytes)
                : SHA256.HashData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }


    public async Task<string?> IssueEnrollmentTokenAsync(
        string computerName,
        CancellationToken cancellationToken)
    {
        var name = NormalizeName(computerName)
            ?? throw new ArgumentException(
                "Invalid computer name.");

        var token = RandomNumberGenerator.GetBytes(32);

        try
        {
            var hash = SHA256.HashData(token);

            await using var connection = CreateConnection();

            await connection.OpenAsync(cancellationToken);

            await using var transaction =
                (SqlTransaction)await connection.BeginTransactionAsync(
                    IsolationLevel.Serializable,
                    cancellationToken);

            await using var command = new SqlCommand(
                """
            SET NOCOUNT ON;

            IF NOT EXISTS
            (
                SELECT 1
                FROM dbo.NodivraAgents
                    WITH (UPDLOCK, HOLDLOCK)
                WHERE ComputerName = @name
            )
            BEGIN
                INSERT INTO dbo.NodivraAgents
                (
                    ComputerName,
                    EnrollmentHash,
                    EnrollmentExpiresUtc
                )
                VALUES
                (
                    @name,
                    @hash,
                    DATEADD(MINUTE, 30, SYSUTCDATETIME())
                );

                SELECT 1;
            END
            ELSE
            BEGIN
                UPDATE dbo.NodivraAgents
                SET EnrollmentHash = @hash,
                    EnrollmentExpiresUtc =
                        DATEADD(MINUTE, 30, SYSUTCDATETIME())
                WHERE ComputerName = @name
                  AND AgentId IS NULL
                  AND IsActive = 1;

                SELECT @@ROWCOUNT;
            END;
            """,
                connection,
                transaction);

            command.Parameters.Add(
                "@name", SqlDbType.NVarChar, 63).Value = name;

            command.Parameters.Add(
                "@hash", SqlDbType.Binary, 32).Value = hash;

            var result = Convert.ToInt32(
                await command.ExecuteScalarAsync(
                    cancellationToken));

            await transaction.CommitAsync(cancellationToken);

            return result == 1
                ? Convert.ToHexString(token)
                : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(token);
        }
    }

    private static bool VerifyPqcEnrollment(
    AgentEnrollmentRequest request)
    {
        // Temporary compatibility with existing Agents.
        // Previously registered PQC keys cannot be removed.

        if (request.PqcPublicKey is null &&
            request.PqcEnrollmentSignature is null)
        {
            return false;
        }

        if (request.PqcPublicKey is not
            { Length: NodivraAgentPqcProtocol.PublicKeySize } ||
            request.PqcEnrollmentSignature is not
            { Length: NodivraAgentPqcProtocol.SignatureSize })
        {
            return false;
        }

        if (!MLDsa.IsSupported)
            return false;

        try
        {
            using var publicKey =
                MLDsa.ImportMLDsaPublicKey(
                    MLDsaAlgorithm.MLDsa65,
                    request.PqcPublicKey);

            var data =
                request.GetPqcEnrollmentBinding();

            return publicKey.VerifyData(
                data,
                request.PqcEnrollmentSignature);
        }
        catch (Exception ex) when (
            ex is CryptographicException
                or NotSupportedException
                or ArgumentException)
        {
            return false;
        }
    }


    public async Task<bool> EnrollAsync(
        AgentEnrollmentRequest request,
        CancellationToken cancellationToken)
    {
        var computerName =
            NormalizeName(request.ComputerName);

        var keyHash =
            HashKey(request.AgentKey, 64);

        var enrollmentHash =
            HashKey(request.EnrollmentToken, 32);

        if (computerName is null ||
            request.AgentId == Guid.Empty ||
            keyHash is null)
        {
            return false;
        }

        // Verify proof of possession before registration.

        if (!VerifyPqcEnrollment(request))
        {
            _logger.LogWarning(
                "NODIVRA PQC | Agent enrollment proof rejected | " +
                "AgentId: {AgentId}",
                request.AgentId);

            return false;
        }

        var publicKey =
            request.PqcPublicKey;

        byte[]? pqcKeyId =
            publicKey is null
                ? null
                : SHA256.HashData(publicKey);

        await using var connection =
            CreateConnection();

        await connection.OpenAsync(cancellationToken);


        await using var command = new SqlCommand(
            """
            UPDATE dbo.NodivraAgents

            SET AgentId = @agentId,

                KeyHash = @keyHash,

                EnrollmentHash = NULL,

                EnrollmentExpiresUtc = NULL,

                RegisteredUtc = COALESCE(
                    RegisteredUtc, SYSUTCDATETIME()),

                PqcPublicKey = COALESCE(
                    PqcPublicKey, @publicKey),

                PqcKeyId = COALESCE(
                    PqcKeyId, @pqcKeyId),

                PqcKeyRegisteredUtc =
                    CASE
                        WHEN @publicKey IS NOT NULL
                        THEN COALESCE(
                            PqcKeyRegisteredUtc,
                            SYSUTCDATETIME())
                        ELSE PqcKeyRegisteredUtc
                    END

            WHERE ComputerName = @computerName
              AND IsActive = 1

              AND NOT EXISTS
              (
                  SELECT 1
                  FROM dbo.NodivraAgentRetiredIdentities

                  WHERE AgentId = @agentId
                     OR PqcKeyId = @pqcKeyId
              )

              AND NOT EXISTS
              (
                  SELECT 1
                  FROM dbo.NodivraAgentPqcRotations

                  WHERE OldKeyId = @pqcKeyId
              )

              AND
              (
                  (
                      AgentId IS NULL
                      AND EnrollmentHash = @enrollmentHash
                      AND EnrollmentExpiresUtc >
                          SYSUTCDATETIME()
                  )
                  OR
                  (
                      AgentId = @agentId
                      AND KeyHash = @keyHash
                  )
              )

              AND
              (
                  PqcPublicKey IS NULL
                  OR
                  (
                      PqcPublicKey = @publicKey
                      AND PqcKeyId = @pqcKeyId
                  )
              );
            """,
            connection);


        command.Parameters.Add(
            "@computerName",
            SqlDbType.NVarChar,
            63).Value = computerName;

        command.Parameters.Add(
            "@agentId",
            SqlDbType.UniqueIdentifier)
            .Value = request.AgentId;

        command.Parameters.Add(
            "@keyHash",
            SqlDbType.Binary,
            64).Value = keyHash;

        command.Parameters.Add(
            "@enrollmentHash",
            SqlDbType.Binary,
            32).Value =
                (object?)enrollmentHash ?? DBNull.Value;

        command.Parameters.Add(
            "@publicKey",
            SqlDbType.VarBinary,
            NodivraAgentPqcProtocol.PublicKeySize)
            .Value =
                (object?)publicKey ?? DBNull.Value;

        command.Parameters.Add(
            "@pqcKeyId",
            SqlDbType.Binary,
            32).Value =
                (object?)pqcKeyId ?? DBNull.Value;

        try
        {
            var registered =
                await command.ExecuteNonQueryAsync(
                    cancellationToken) == 1;

            if (registered && pqcKeyId is not null)
            {
                _logger.LogInformation(
                    "NODIVRA PQC | Agent ML-DSA-65 enrollment SUCCESS | " +
                    "Computer: {Computer} | KeyId: {KeyId}",
                    computerName,
                    Convert.ToHexString(pqcKeyId));
            }

            return registered;
        }
        catch (SqlException ex)
            when (ex.Number is 2601 or 2627)
        {
            // AgentId or PQC key already registered.

            return false;
        }
    }


    public async Task<string?> AuthenticatePqcAsync(
    Guid agentId,
    byte[] keyId,
    long timestamp,
    byte[] nonce,
    byte[] payloadHash,
    byte[] signature,
    CancellationToken cancellationToken)
    {
        // ==============================================
        // INPUT VALIDATION
        // ==============================================

        if (agentId == Guid.Empty ||
            keyId.Length !=
                NodivraAgentPqcProtocol.KeyIdSize ||
            nonce.Length !=
                NodivraAgentPqcProtocol.NonceSize ||
            payloadHash.Length !=
                NodivraAgentPqcProtocol.PayloadHashSize ||
            signature.Length !=
                NodivraAgentPqcProtocol.SignatureSize)
        {
            return null;
        }

        if (!MLDsa.IsSupported)
        {
            return null;
        }

        var now =
            DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        if (!NodivraAgentPqcProtocol.IsTimestampValid(
                timestamp,
                now))
        {
            return null;
        }

        // ==============================================
        // LOAD REGISTERED AGENT PUBLIC KEY
        // ==============================================

        await using var connection =
            CreateConnection();

        await connection.OpenAsync(cancellationToken);

        string computerName;

        byte[] publicKey;

        await using (var command = new SqlCommand(
            """
        SELECT ComputerName, PqcPublicKey
        FROM dbo.NodivraAgents
        WHERE AgentId = @agentId
          AND IsActive = 1
          AND PqcKeyId = @keyId
          AND PqcPublicKey IS NOT NULL;
        """,
            connection))
        {
            command.Parameters.Add(
                "@agentId",
                SqlDbType.UniqueIdentifier)
                .Value = agentId;

            command.Parameters.Add(
                "@keyId",
                SqlDbType.Binary,
                NodivraAgentPqcProtocol.KeyIdSize)
                .Value = keyId;

            await using var reader =
                await command.ExecuteReaderAsync(
                    cancellationToken);

            if (!await reader.ReadAsync(
                    cancellationToken))
            {
                return null;
            }

            computerName =
                reader.GetString(0);

            publicKey =
                (byte[])reader["PqcPublicKey"];
        }

        if (publicKey.Length !=
            NodivraAgentPqcProtocol.PublicKeySize)
        {
            return null;
        }

        // Verify that the stored KeyId matches the key.

        var expectedKeyId =
            SHA256.HashData(publicKey);

        if (!CryptographicOperations.FixedTimeEquals(
                expectedKeyId,
                keyId))
        {
            return null;
        }

        // ==============================================
        // VERIFY ML-DSA-65 SIGNATURE
        // ==============================================

        try
        {
            using var verifier =
                MLDsa.ImportMLDsaPublicKey(
                    MLDsaAlgorithm.MLDsa65,
                    publicKey);

            var signingData =
                NodivraAgentPqcProtocol.CreateHeartbeatData(
                    agentId,
                    keyId,
                    timestamp,
                    nonce,
                    payloadHash);

            if (!verifier.VerifyData(
                    signingData,
                    signature))
            {
                return null;
            }
        }
        catch (Exception ex) when (
            ex is CryptographicException
                or ArgumentException
                or NotSupportedException)
        {
            return null;
        }

        // ==============================================
        // ATOMIC REPLAY PROTECTION
        // ==============================================

        await using var replayCommand = new SqlCommand(
            """
        SET NOCOUNT ON;

        DECLARE @now bigint =
            DATEDIFF_BIG(
                SECOND,
                CONVERT(datetime2(0), '19700101', 112),
                SYSUTCDATETIME()
            );

        INSERT INTO dbo.NodivraAgentReplayNonces
        (
            AgentId,
            Nonce,
            ExpiresUnix
        )
        SELECT
            @agentId,
            @nonce,
            @timestamp + @clockSkew

        FROM dbo.NodivraAgents

        WHERE AgentId = @agentId
          AND IsActive = 1
          AND PqcKeyId = @keyId
          AND PqcPublicKey = @publicKey
          AND ComputerName = @computerName

          AND @timestamp BETWEEN
              (@now - @clockSkew)
              AND
              (@now + @clockSkew);

        DECLARE @accepted int = @@ROWCOUNT;

        IF @accepted = 1
        BEGIN
            DELETE FROM dbo.NodivraAgentReplayNonces
            WHERE AgentId = @agentId
              AND ExpiresUnix <
                  (@now - @retention);
        END;

        SELECT @accepted;
        """,
            connection);

        replayCommand.Parameters.Add(
            "@agentId",
            SqlDbType.UniqueIdentifier)
            .Value = agentId;

        replayCommand.Parameters.Add(
            "@keyId",
            SqlDbType.Binary,
            NodivraAgentPqcProtocol.KeyIdSize)
            .Value = keyId;

        replayCommand.Parameters.Add(
            "@publicKey",
            SqlDbType.VarBinary,
            NodivraAgentPqcProtocol.PublicKeySize)
            .Value = publicKey;

        replayCommand.Parameters.Add(
            "@computerName",
            SqlDbType.NVarChar,
            63).Value = computerName;

        replayCommand.Parameters.Add(
            "@nonce",
            SqlDbType.Binary,
            NodivraAgentPqcProtocol.NonceSize)
            .Value = nonce;

        replayCommand.Parameters.Add(
            "@timestamp",
            SqlDbType.BigInt)
            .Value = timestamp;

        replayCommand.Parameters.Add(
            "@clockSkew",
            SqlDbType.Int)
            .Value =
                NodivraAgentPqcProtocol
                    .AllowedClockSkewSeconds;

        replayCommand.Parameters.Add(
            "@retention",
            SqlDbType.Int)
            .Value =
                NodivraAgentPqcProtocol
                    .ReplayRetentionSeconds;

        try
        {
            var accepted = Convert.ToInt32(
                await replayCommand.ExecuteScalarAsync(
                    cancellationToken));

            return accepted == 1
                ? computerName
                : null;
        }
        catch (SqlException ex)
            when (ex.Number is 2601 or 2627)
        {
            _logger.LogWarning(
                "NODIVRA PQC | Agent replay attack blocked | " +
                "AgentId: {AgentId}",
                agentId);

            return null;
        }
    }


    // ==================================================
    // POST-QUANTUM AGENT KEY ROTATION
    // ==================================================

#pragma warning disable SYSLIB5006

    private static bool VerifyRotationSignature(
        byte[] publicKey,
        byte[] signingData,
        byte[] signature)
    {
        try
        {
            using var verifier =
                MLDsa.ImportMLDsaPublicKey(
                    MLDsaAlgorithm.MLDsa65,
                    publicKey);

            return verifier.VerifyData(
                signingData,
                signature);
        }
        catch (Exception ex) when (
            ex is CryptographicException
                or ArgumentException
                or NotSupportedException)
        {
            return false;
        }
    }

    public async Task<bool> RotatePqcKeyAsync(
        AgentPqcRotationRequest request,
        CancellationToken cancellationToken)
    {
        // ==============================================
        // VALIDATE ROTATION REQUEST
        // ==============================================

        if (!MLDsa.IsSupported ||
            request.AgentId == Guid.Empty ||
            request.OldKeyId is not
            { Length: NodivraAgentPqcProtocol.KeyIdSize } ||
            request.NewPublicKey is not
            { Length: NodivraAgentPqcProtocol.PublicKeySize } ||
            request.OldSignature is not
            { Length: NodivraAgentPqcProtocol.SignatureSize } ||
            request.NewSignature is not
            { Length: NodivraAgentPqcProtocol.SignatureSize })
        {
            return false;
        }

        var now =
            DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        if (!NodivraAgentPqcProtocol.IsTimestampValid(
                request.Timestamp,
                now))
        {
            return false;
        }

        var newKeyId =
            SHA256.HashData(
                request.NewPublicKey);

        if (CryptographicOperations.FixedTimeEquals(
                request.OldKeyId,
                newKeyId))
        {
            return false;
        }

        var signingData =
            NodivraAgentPqcRotationProtocol
                .CreateRotationData(
                    request.AgentId,
                    request.OldKeyId,
                    request.NewPublicKey,
                    request.Timestamp);

        // Verify possession of the new private key.

        if (!VerifyRotationSignature(
                request.NewPublicKey,
                signingData,
                request.NewSignature))
        {
            return false;
        }

        // ==============================================
        // START DATABASE TRANSACTION
        // ==============================================

        await using var connection =
            CreateConnection();

        await connection.OpenAsync(
            cancellationToken);

        await using var transaction =
            (SqlTransaction)
                await connection.BeginTransactionAsync(
                    IsolationLevel.ReadCommitted,
                    cancellationToken);

        byte[] currentPublicKey;

        byte[] currentKeyId;

        // Lock the current Agent registration to prevent
        // simultaneous changes to its key.

        await using (var command = new SqlCommand(
            """
            SELECT PqcPublicKey, PqcKeyId
            FROM dbo.NodivraAgents
                WITH (UPDLOCK, HOLDLOCK)

            WHERE AgentId = @agentId
                             AND IsActive = 1
                             AND PqcKeyId = @oldKeyId
                             AND PqcPublicKey = @oldPublicKey

                             AND NOT EXISTS
                             (
                                 SELECT 1
                                 FROM dbo.NodivraAgentRetiredIdentities
                                 WHERE PqcKeyId = @newKeyId
                             )

                             AND NOT EXISTS
                             (
                                 SELECT 1
                                 FROM dbo.NodivraAgentPqcRotations
                                 WHERE OldKeyId = @newKeyId
                             )

                             AND NOT EXISTS
                             (
                                 SELECT 1
                                 FROM dbo.NodivraAgentPqcRotations

                                 WHERE AgentId = @agentId

                                   AND
                                   (
                                       OldKeyId = @newKeyId
                                       OR
                                       NewKeyId = @newKeyId
                                   )
                             );
            """,
            connection,
            transaction))
        {
            command.Parameters.Add(
                "@agentId",
                SqlDbType.UniqueIdentifier)
                .Value = request.AgentId;

            await using var reader =
                await command.ExecuteReaderAsync(
                    cancellationToken);

            if (!await reader.ReadAsync(
                    cancellationToken))
            {
                return false;
            }

            currentPublicKey =
                (byte[])reader["PqcPublicKey"];

            currentKeyId =
                (byte[])reader["PqcKeyId"];
        }

        if (currentPublicKey.Length !=
                NodivraAgentPqcProtocol.PublicKeySize ||
            !CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(currentPublicKey),
                currentKeyId))
        {
            return false;
        }

        // ==============================================
        // RECOVER A PREVIOUSLY COMPLETED ROTATION
        // ==============================================

        if (CryptographicOperations.FixedTimeEquals(
                currentKeyId,
                newKeyId))
        {
            if (!CryptographicOperations.FixedTimeEquals(
                    currentPublicKey,
                    request.NewPublicKey))
            {
                return false;
            }

            await using var receiptCommand =
                new SqlCommand(
                    """
                    SELECT OldPublicKey
                    FROM dbo.NodivraAgentPqcRotations

                    WHERE AgentId = @agentId
                      AND OldKeyId = @oldKeyId
                      AND NewKeyId = @newKeyId;
                    """,
                    connection,
                    transaction);

            receiptCommand.Parameters.Add(
                "@agentId",
                SqlDbType.UniqueIdentifier)
                .Value = request.AgentId;

            receiptCommand.Parameters.Add(
                "@oldKeyId",
                SqlDbType.Binary,
                32).Value = request.OldKeyId;

            receiptCommand.Parameters.Add(
                "@newKeyId",
                SqlDbType.Binary,
                32).Value = newKeyId;

            var result =
                await receiptCommand.ExecuteScalarAsync(
                    cancellationToken);

            if (result is not byte[] oldPublicKey)
                return false;

            if (!CryptographicOperations.FixedTimeEquals(
                    SHA256.HashData(oldPublicKey),
                    request.OldKeyId))
            {
                return false;
            }

            if (!VerifyRotationSignature(
                    oldPublicKey,
                    signingData,
                    request.OldSignature))
            {
                return false;
            }

            await transaction.CommitAsync(
                cancellationToken);

            _logger.LogInformation(
                "NODIVRA PQC | Previous Agent rotation confirmed | " +
                "AgentId: {AgentId} | KeyId: {KeyId}",
                request.AgentId,
                Convert.ToHexString(newKeyId));

            return true;
        }

        // ==============================================
        // VERIFY THE CURRENT PRIVATE KEY
        // ==============================================

        if (!CryptographicOperations.FixedTimeEquals(
                currentKeyId,
                request.OldKeyId))
        {
            return false;
        }

        if (!VerifyRotationSignature(
                currentPublicKey,
                signingData,
                request.OldSignature))
        {
            return false;
        }

        // ==============================================
        // RECHECK TIMESTAMP BEFORE CHANGING THE KEY
        // ==============================================

        if (!NodivraAgentPqcProtocol.IsTimestampValid(
                request.Timestamp,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds()))
        {
            return false;
        }

        // ==============================================
        // UPDATE REGISTERED PUBLIC KEY
        // ==============================================

        await using var rotationCommand =
            new SqlCommand(
                """
                SET NOCOUNT ON;

                UPDATE dbo.NodivraAgents

                SET PqcPublicKey = @newPublicKey,

                    PqcKeyId = @newKeyId,

                    PqcKeyRegisteredUtc =
                        SYSUTCDATETIME()

                WHERE AgentId = @agentId
                  AND IsActive = 1
                  AND PqcKeyId = @oldKeyId
                  AND PqcPublicKey = @oldPublicKey

                                  AND NOT EXISTS
                (
                    SELECT 1
                    FROM dbo.NodivraAgentRetiredIdentities
                    WHERE PqcKeyId = @newKeyId
                )

                AND NOT EXISTS
                (
                    SELECT 1
                    FROM dbo.NodivraAgentPqcRotations
                    WHERE OldKeyId = @newKeyId
                )

                  AND NOT EXISTS
                  (
                      SELECT 1
                      FROM dbo.NodivraAgentPqcRotations

                      WHERE AgentId = @agentId

                        AND
                        (
                            OldKeyId = @newKeyId
                            OR
                            NewKeyId = @newKeyId
                        )
                  );

                IF @@ROWCOUNT = 1
                BEGIN
                    INSERT INTO
                        dbo.NodivraAgentPqcRotations
                    (
                        AgentId,
                        OldKeyId,
                        NewKeyId,
                        OldPublicKey
                    )
                    VALUES
                    (
                        @agentId,
                        @oldKeyId,
                        @newKeyId,
                        @oldPublicKey
                    );

                    SELECT 1;
                END
                ELSE
                BEGIN
                    SELECT 0;
                END;
                """,
                connection,
                transaction);

        rotationCommand.Parameters.Add(
            "@agentId",
            SqlDbType.UniqueIdentifier)
            .Value = request.AgentId;

        rotationCommand.Parameters.Add(
            "@oldKeyId",
            SqlDbType.Binary,
            32).Value = request.OldKeyId;

        rotationCommand.Parameters.Add(
            "@newKeyId",
            SqlDbType.Binary,
            32).Value = newKeyId;

        rotationCommand.Parameters.Add(
            "@oldPublicKey",
            SqlDbType.VarBinary,
            NodivraAgentPqcProtocol.PublicKeySize)
            .Value = currentPublicKey;

        rotationCommand.Parameters.Add(
            "@newPublicKey",
            SqlDbType.VarBinary,
            NodivraAgentPqcProtocol.PublicKeySize)
            .Value = request.NewPublicKey;

        try
        {
            var accepted = Convert.ToInt32(
                await rotationCommand.ExecuteScalarAsync(
                    cancellationToken));

            if (accepted != 1)
            {
                return false;
            }

            await transaction.CommitAsync(
                cancellationToken);

            _logger.LogInformation(
                "NODIVRA PQC | AGENT KEY ROTATION SUCCESS | " +
                "AgentId: {AgentId} | " +
                "Old KeyId: {OldKeyId} | " +
                "New KeyId: {NewKeyId}",
                request.AgentId,
                Convert.ToHexString(request.OldKeyId),
                Convert.ToHexString(newKeyId));

            return true;
        }
        catch (SqlException ex)
            when (ex.Number is 2601 or 2627)
        {
            _logger.LogWarning(
                "NODIVRA PQC | Duplicate Agent key rotation rejected | " +
                "AgentId: {AgentId}",
                request.AgentId);

            return false;
        }
    }
}
