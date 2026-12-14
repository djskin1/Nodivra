
using System.Security.Cryptography;
using System.Text;

namespace Nodivra.Shared;

public sealed class AgentEnrollmentRequest
{
    public Guid AgentId { get; set; }

    public string ComputerName { get; set; } = "";

    public string AgentKey { get; set; } = "";

    public string? EnrollmentToken { get; set; }

    public string? DevelopmentProof { get; set; }

    // POST-QUANTUM ENROLLMENT

    public byte[]? PqcPublicKey { get; set; }

    public byte[]? PqcEnrollmentSignature { get; set; }

    public byte[] GetPqcEnrollmentBinding()
    {
        if (PqcPublicKey is not
            { Length: NodivraAgentPqcProtocol.PublicKeySize })
        {
            throw new CryptographicException(
                "Invalid ML-DSA public key.");
        }

        return NodivraAgentPqcProtocol.CreateEnrollmentData(
            AgentId,
            ComputerName,
            AgentKey,
            PqcPublicKey);
    }

    public byte[] GetDevelopmentBinding()
    {
        var binding =
            $"{AgentId:D}|{ComputerName}|{AgentKey}";

        // Preserve compatibility with existing agents.

        if (PqcPublicKey is null &&
            PqcEnrollmentSignature is null)
        {
            return SHA512.HashData(
                Encoding.UTF8.GetBytes(binding));
        }

        if (PqcPublicKey is not
            { Length: NodivraAgentPqcProtocol.PublicKeySize } ||
            PqcEnrollmentSignature is not
            { Length: NodivraAgentPqcProtocol.SignatureSize })
        {
            throw new CryptographicException(
                "Invalid PQC enrollment proof.");
        }

        binding +=
            "|PQC-V1|" +
            Convert.ToBase64String(PqcPublicKey) +
            "|" +
            Convert.ToBase64String(
                PqcEnrollmentSignature);

        return SHA512.HashData(
            Encoding.UTF8.GetBytes(binding));
    }
}

public sealed record AgentEnrollmentIssueRequest(
    string ComputerName);

public sealed record AgentEnrollmentGrant(
    string ComputerName,
    string EnrollmentToken);
