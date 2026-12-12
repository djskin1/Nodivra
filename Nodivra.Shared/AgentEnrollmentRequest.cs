namespace Nodivra.Shared;
public sealed class AgentEnrollmentRequest
{
    public Guid AgentId { get; set; }
    public string ComputerName { get; set; } = "";
    public string AgentKey { get; set; } = "";
    public string? EnrollmentToken { get; set; }
    public string? DevelopmentProof { get; set; }

    public byte[] GetDevelopmentBinding()
    {
        return System.Security.Cryptography.SHA512.HashData(
            System.Text.Encoding.UTF8.GetBytes(
                $"{AgentId:D}|{ComputerName}|{AgentKey}"));
    }
}

public sealed record AgentEnrollmentIssueRequest(
    string ComputerName);

public sealed record AgentEnrollmentGrant(
    string ComputerName,
    string EnrollmentToken);
