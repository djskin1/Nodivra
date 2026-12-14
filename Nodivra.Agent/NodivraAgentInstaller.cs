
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
            NodivraAgentIdentity.LoadOrCreate(
                configuration);

        using var pqcIdentity =
            NodivraAgentPqcIdentity.LoadOrCreate(
                configuration,
                identity.AgentId);

        var request = new AgentEnrollmentRequest
        {
            AgentId = identity.AgentId,
            ComputerName = Environment.MachineName,
            AgentKey = identity.AgentKey,
            EnrollmentToken = enrollmentToken
        };

        pqcIdentity.AddEnrollmentProof(request);

        using var client =
            clients.CreateClient("NodivraApi");

        using var response =
            await client.PostAsJsonAsync(
                "api/agents/enroll",
                request,
                cancellationToken);

        response.EnsureSuccessStatusCode();

        Console.WriteLine(
            "NODIVRA | Agent installation registered successfully.");

        Console.WriteLine(
            "NODIVRA PQC | Agent ML-DSA-65 enrollment SUCCESS.");

        Console.WriteLine(
            $"NODIVRA PQC | Agent KeyId: {pqcIdentity.GetKeyId()}");
    }
}
