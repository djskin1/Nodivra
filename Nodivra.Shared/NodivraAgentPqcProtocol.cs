
using System.Security.Cryptography;
using System.Text;

namespace Nodivra.Shared;

public static class NodivraAgentPqcProtocol
{
    public const string Algorithm = "ML-DSA-65";

    public const int PrivateSeedSize = 32;

    public const int PublicKeySize = 1952;

    public const int SignatureSize = 3309;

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

    public static string GetKeyId(byte[] publicKey)
    {
        return Convert.ToHexString(
            SHA256.HashData(publicKey));
    }
}
