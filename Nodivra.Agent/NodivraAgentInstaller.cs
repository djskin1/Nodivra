
using System.Net.Http.Json;
using Nodivra.Shared;

namespace Nodivra.Agent;

public static class NodivraAgentInstaller
{
    public static async Task RegisterAsync(
        IHttpClientFactory clients,
        IConfiguration configuration,
        string enrollmentToken,
        CancellationToken cancellationToken = default)
    {
        var identity =
            NodivraAgentIdentity.LoadOrCreate(configuration);

        using var client =
            clients.CreateClient("NodivraApi");

        using var response = await client.PostAsJsonAsync(
            "api/agents/enroll",
            new AgentEnrollmentRequest
            {
                AgentId = identity.AgentId,
                ComputerName = Environment.MachineName,
                AgentKey = identity.AgentKey,
                EnrollmentToken = enrollmentToken
            },
            cancellationToken);

        response.EnsureSuccessStatusCode();

        Console.WriteLine(
            "NODIVRA | Agent installation registered successfully.");
    }
}
