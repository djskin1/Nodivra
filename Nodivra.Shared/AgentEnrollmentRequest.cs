namespace Nodivra.Shared;

public sealed class AgentEnrollmentRequest
{
    public Guid AgentId { get; set; }
    public string ComputerName { get; set; } = "";
    public string AgentKey { get; set; } = "";
    public string? EnrollmentToken { get; set; }
}

public sealed record AgentEnrollmentIssueRequest(
    string ComputerName);

public sealed record AgentEnrollmentGrant(
    string ComputerName,
    string EnrollmentToken);
