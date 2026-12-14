using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Nodivra.Shared;

public static class NodivraAgentPqcRotationProtocol
{
    // ==================================================
    // KEY ROTATION POLICY
    // ==================================================

    public static TimeSpan RotationInterval =>
        TimeSpan.FromDays(90);

    public const string RotationPath =
        "/api/agents/rotate-key";

    // ==================================================
    // SIGNED ROTATION PROTOCOL
    // ==================================================

    public static byte[] CreateRotationData(
        Guid agentId,
        byte[] oldKeyId,
        byte[] newPublicKey,
        long timestamp)
    {
        if (agentId == Guid.Empty)
        {
            throw new ArgumentException(
                "Invalid AgentId.");
        }

        if (oldKeyId.Length !=
                NodivraAgentPqcProtocol.KeyIdSize ||
            newPublicKey.Length !=
                NodivraAgentPqcProtocol.PublicKeySize)
        {
            throw new CryptographicException(
                "Invalid Agent rotation data.");
        }

        var newPublicKeyHash =
            SHA512.HashData(newPublicKey);

        var data =
            "NODIVRA-AGENT-KEY-ROTATION-V1" +
            $"|{NodivraAgentPqcProtocol.Algorithm}" +
            "|POST" +
            $"|{RotationPath}" +
            $"|{agentId:D}" +
            $"|{Convert.ToHexString(oldKeyId)}" +
            $"|{Convert.ToHexString(newPublicKeyHash)}" +
            $"|{timestamp.ToString(CultureInfo.InvariantCulture)}";

        return Encoding.UTF8.GetBytes(data);
    }
}

// ======================================================
// AGENT KEY ROTATION REQUEST
// ======================================================

public sealed class AgentPqcRotationRequest
{
    public Guid AgentId { get; set; }

    public long Timestamp { get; set; }

    public byte[] OldKeyId { get; set; } =
        Array.Empty<byte>();

    public byte[] NewPublicKey { get; set; } =
        Array.Empty<byte>();

    public byte[] OldSignature { get; set; } =
        Array.Empty<byte>();

    public byte[] NewSignature { get; set; } =
        Array.Empty<byte>();
}
