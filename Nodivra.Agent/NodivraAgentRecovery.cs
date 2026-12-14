
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Nodivra.Shared;

namespace Nodivra.Agent;

public static class NodivraAgentRecovery
{
    // ==================================================
    // EXCLUSIVE PROCESS LOCK
    // ==================================================

    public static FileStream AcquireStateLock(
        IConfiguration configuration)
    {
        var root =
            NodivraAgentIdentity.GetRootDirectory(
                configuration);

        Directory.CreateDirectory(root);

        return new FileStream(
            Path.Combine(
                root,
                "agent-process.lock"),
            FileMode.OpenOrCreate,
            FileAccess.ReadWrite,
            FileShare.None);
    }

    // ==================================================
    // RECOVER AGENT IDENTITY
    // ==================================================

    public static async Task RecoverAsync(
        IHttpClientFactory clients,
        IConfiguration configuration,
        string recoveryToken,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException();
        }

        recoveryToken =
            recoveryToken.Trim().ToUpperInvariant();

        if (recoveryToken.Length !=
                NodivraAgentRecoveryProtocol.TokenSize * 2 ||
            !recoveryToken.All(Uri.IsHexDigit))
        {
            throw new InvalidOperationException(
                "Invalid recovery token.");
        }

        var tokenBytes =
            Convert.FromHexString(recoveryToken);

        string generation;

        try
        {
            generation =
                "recovery-" +
                Convert.ToHexString(
                    SHA256.HashData(tokenBytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(
                tokenBytes);
        }

        var root =
            NodivraAgentIdentity.GetRootDirectory(
                configuration);

        Directory.CreateDirectory(root);

        var generationPath =
            Path.Combine(root, generation);

        Directory.CreateDirectory(
            generationPath);

        // A retry with the same token uses exactly the
        // same prepared identity and signing key.

        var stagedConfiguration =
            new ConfigurationBuilder()

                .AddInMemoryCollection(
                    new Dictionary<string, string?>
                    {
                        ["Agent:StateDirectory"] =
                            generationPath
                    })

                .Build();

        var identity =
            NodivraAgentIdentity.LoadOrCreate(
                stagedConfiguration);

        using var pqcIdentity =
            NodivraAgentPqcIdentity.LoadOrCreate(
                stagedConfiguration,
                identity.AgentId);

        var request =
            new AgentEnrollmentRequest
            {
                AgentId = identity.AgentId,

                ComputerName =
                    Environment.MachineName,

                AgentKey =
                    identity.AgentKey,

                EnrollmentToken =
                    recoveryToken
            };

        pqcIdentity.AddEnrollmentProof(
            request);

        using var client =
            clients.CreateClient(
                "NodivraApi");

        using var response =
            await client.PostAsJsonAsync(
                NodivraAgentRecoveryProtocol
                    .RecoveryPath,
                request,
                cancellationToken);

        if (response.StatusCode !=
            HttpStatusCode.NoContent)
        {
            throw new InvalidOperationException(
                $"Agent recovery rejected: " +
                $"HTTP {(int)response.StatusCode}");
        }

        // Only activate the new local identity after
        // the API has confirmed recovery.

        ActivateGeneration(
            root,
            generation);

        Console.WriteLine(
            "NODIVRA PQC | AGENT RECOVERY SUCCESS");

        Console.WriteLine(
            $"NODIVRA | New AgentId: {identity.AgentId}");

        Console.WriteLine(
            $"NODIVRA | New KeyId: {pqcIdentity.GetKeyId()}");
    }

    // ==================================================
    // ATOMIC GENERATION ACTIVATION
    // ==================================================

    private static void ActivateGeneration(
        string root,
        string generation)
    {
        var pointerPath =
            Path.Combine(
                root,
                "active-generation");

        var temporaryPath =
            pointerPath + "." +
            Guid.NewGuid().ToString("N") +
            ".tmp";

        try
        {
            var bytes =
                Encoding.UTF8.GetBytes(generation);

            using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None))
            {
                stream.Write(bytes);

                stream.Flush(flushToDisk: true);
            }

            File.Move(
                temporaryPath,
                pointerPath,
                overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    // ==================================================
    // SECRET CONSOLE INPUT
    // ==================================================

    public static string ReadRecoveryToken()
    {
        if (Console.IsInputRedirected)
        {
            return Console.ReadLine()
                ?? throw new InvalidOperationException(
                    "Recovery token missing.");
        }

        Console.Write(
            "NODIVRA | Enter recovery token: ");

        var input =
            new StringBuilder();

        while (true)
        {
            var key =
                Console.ReadKey(intercept: true);

            if (key.Key == ConsoleKey.Enter)
                break;

            if (key.Key == ConsoleKey.Backspace)
            {
                if (input.Length > 0)
                    input.Length--;

                continue;
            }

            if (Uri.IsHexDigit(key.KeyChar) &&
                input.Length < 64)
            {
                input.Append(key.KeyChar);
            }
        }

        Console.WriteLine();

        return input.ToString();
    }
}