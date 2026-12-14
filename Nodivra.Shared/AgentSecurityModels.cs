
namespace Nodivra.Shared;

public static class NodivraAgentRecoveryProtocol
{
    public const int TokenSize = 32;

    public const int TokenLifetimeMinutes = 30;

    public const string RecoveryPath =
        "/api/agents/recover";
}

public sealed record AgentSecurityState(
    Guid AgentId,
    string ComputerName,
    bool IsActive,
    string? KeyId,
    bool RecoveryPending);

public sealed record AgentSecurityCommand(
    Guid AgentId);

public sealed record AgentRecoveryGrant(
    string ComputerName,
    string RecoveryToken,
    int ValidForMinutes);
