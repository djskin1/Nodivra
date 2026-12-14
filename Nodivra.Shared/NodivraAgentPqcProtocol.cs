
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Nodivra.Shared;

public static class NodivraAgentPqcProtocol
{
    // ==================================================
    // CRYPTOGRAPHIC POLICY
    // ==================================================

    public const string Algorithm = "ML-DSA-65";

    public const int PrivateSeedSize = 32;

    public const int PublicKeySize = 1952;

    public const int SignatureSize = 3309;

    public const int KeyIdSize = 32;

    public const int NonceSize = 16;

    public const int PayloadHashSize = 64;

    public const int AllowedClockSkewSeconds = 120;

    public const int ReplayRetentionSeconds = 300;

    public const int MaxHeartbeatBytes =
        4 * 1024 * 1024;

    public const string HeartbeatPath =
        "/api/agents/heartbeat";

    // ==================================================
    // HTTP HEADERS
    // ==================================================

    public const string AgentIdHeader =
        "X-Nodivra-Agent-Id";

    public const string AlgorithmHeader =
        "X-Nodivra-Agent-Algorithm";

    public const string KeyIdHeader =
        "X-Nodivra-Agent-KeyId";

    public const string TimestampHeader =
        "X-Nodivra-Agent-Timestamp";

    public const string NonceHeader =
        "X-Nodivra-Agent-Nonce";

    public const string SignatureHeader =
        "X-Nodivra-Agent-Signature";

    // ==================================================
    // EXISTING ENROLLMENT PROTOCOL
    // ==================================================

    public static byte[] CreateEnrollmentData(
        Guid agentId,
        string computerName,
        string agentKey,
        byte[] publicKey)
    {
        var normalizedName =
            computerName.Trim().ToUpperInvariant();

        var agentKeyHash =
            Convert.ToHexString(
                SHA512.HashData(
                    Encoding.UTF8.GetBytes(agentKey)));

        var publicKeyHash =
            Convert.ToHexString(
                SHA512.HashData(publicKey));

        var data =
            "NODIVRA-AGENT-ENROLLMENT-V1" +
            $"|{agentId:D}" +
            $"|{normalizedName}" +
            $"|{agentKeyHash}" +
            $"|{publicKeyHash}";

        return Encoding.UTF8.GetBytes(data);
    }

    // ==================================================
    // KEY IDENTIFICATION
    // ==================================================

    public static string GetKeyId(byte[] publicKey)
    {
        return Convert.ToHexString(
            SHA256.HashData(publicKey));
    }

    // ==================================================
    // TIMESTAMP VALIDATION
    // ==================================================

    public static bool IsTimestampValid(
        long timestamp,
        long currentTimestamp)
    {
        return timestamp >=
                   currentTimestamp - AllowedClockSkewSeconds
            && timestamp <=
                   currentTimestamp + AllowedClockSkewSeconds;
    }

    // ==================================================
    // SIGNED HEARTBEAT PROTOCOL
    // ==================================================

    public static byte[] CreateHeartbeatData(
        Guid agentId,
        byte[] keyId,
        long timestamp,
        byte[] nonce,
        byte[] payloadHash)
    {
        if (agentId == Guid.Empty)
        {
            throw new ArgumentException(
                "Invalid AgentId.");
        }

        if (keyId.Length != KeyIdSize ||
            nonce.Length != NonceSize ||
            payloadHash.Length != PayloadHashSize)
        {
            throw new CryptographicException(
                "Invalid heartbeat signing data.");
        }

        var data =
            "NODIVRA-AGENT-HEARTBEAT-V1" +
            $"|{Algorithm}" +
            "|POST" +
            $"|{HeartbeatPath}" +
            $"|{agentId:D}" +
            $"|{Convert.ToHexString(keyId)}" +
            $"|{timestamp.ToString(CultureInfo.InvariantCulture)}" +
            $"|{Convert.ToHexString(nonce)}" +
            $"|{Convert.ToHexString(payloadHash)}";

        return Encoding.UTF8.GetBytes(data);
    }
}