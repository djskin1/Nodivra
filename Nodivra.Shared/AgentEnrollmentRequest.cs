namespace Nodivra.Shared;

public sealed class AgentEnrollmentRequest
{
    public Guid AgentId { get; set; }
    public string ComputerName { get; set; } = "";
    public string AgentKey { get; set; } = "";
    public string? EnrollmentToken { get; set; }
}
