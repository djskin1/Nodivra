
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Shared;
using System.Data;
using System.Security.Cryptography;

namespace Nodivra.Api.Security;

public sealed class NodivraAgentRegistry
{
    private readonly NodivraDbContext _database;

    public NodivraAgentRegistry(
        NodivraDbContext database)
    {
        _database = database;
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
                    RegisteredUtc, SYSUTCDATETIME())
            WHERE ComputerName = @computerName
              AND IsActive = 1
              AND
              (
                  (
                      AgentId IS NULL
                      AND EnrollmentHash = @enrollmentHash
                      AND EnrollmentExpiresUtc > SYSUTCDATETIME()
                  )
                  OR
                  (
                      AgentId = @agentId
                      AND KeyHash = @keyHash
                  )
              );
            """,
            connection);

        command.Parameters.Add(
            "@computerName", SqlDbType.NVarChar, 63)
            .Value = computerName;

        command.Parameters.Add(
            "@agentId", SqlDbType.UniqueIdentifier)
            .Value = request.AgentId;

        command.Parameters.Add(
            "@keyHash", SqlDbType.Binary, 64)
            .Value = keyHash;

        command.Parameters.Add(
            "@enrollmentHash", SqlDbType.Binary, 32)
            .Value = (object?)enrollmentHash ?? DBNull.Value;

        try
        {
            return await command.ExecuteNonQueryAsync(
                cancellationToken) == 1;
        }
        catch (SqlException ex)
            when (ex.Number is 2601 or 2627)
        {
            // Agent-identiteit is al in gebruik.
            return false;
        }
    }

    public async Task<string?> AuthenticateAsync(
        Guid agentId,
        string? agentKey,
        CancellationToken cancellationToken)
    {
        var suppliedHash = HashKey(agentKey, 64);

        if (agentId == Guid.Empty || suppliedHash is null)
            return null;

        await using var connection =
            CreateConnection();

        await connection.OpenAsync(cancellationToken);

        await using var command = new SqlCommand(
            """
            SELECT ComputerName, KeyHash
            FROM dbo.NodivraAgents
            WHERE AgentId = @agentId
              AND IsActive = 1
              AND KeyHash IS NOT NULL;
            """,
            connection);

        command.Parameters.Add(
            "@agentId", SqlDbType.UniqueIdentifier)
            .Value = agentId;

        await using var reader =
            await command.ExecuteReaderAsync(
                cancellationToken);

        if (!await reader.ReadAsync(cancellationToken))
            return null;

        var expectedHash = (byte[])reader["KeyHash"];

        return CryptographicOperations.FixedTimeEquals(
            expectedHash, suppliedHash)
            ? reader.GetString(0)
            : null;
    }
}
