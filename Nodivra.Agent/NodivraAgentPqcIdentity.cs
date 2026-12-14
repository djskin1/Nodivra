
using System.Security.Cryptography;
using Nodivra.Shared;

namespace Nodivra.Agent;

#pragma warning disable SYSLIB5006

public sealed class NodivraAgentPqcIdentity : IDisposable
{
    private readonly MLDsa _privateKey;
    private readonly Guid _agentId;

    private NodivraAgentPqcIdentity(
        Guid agentId,
        MLDsa privateKey)
    {
        _agentId = agentId;
        _privateKey = privateKey;
    }

    // ==================================================
    // PUBLIC KEY
    // ==================================================

    public byte[] GetPublicKey()
    {
        return _privateKey.ExportMLDsaPublicKey();
    }

    public string GetKeyId()
    {
        return NodivraAgentPqcProtocol.GetKeyId(
            GetPublicKey());
    }

    // ==================================================
    // AUTOMATIC KEY PROVISIONING
    // ==================================================

    public static NodivraAgentPqcIdentity LoadOrCreate(
        IConfiguration configuration,
        Guid agentId)
    {
        if (!OperatingSystem.IsWindows() ||
            !MLDsa.IsSupported)
        {
            throw new PlatformNotSupportedException(
                "NODIVRA | ML-DSA-65 Agent authentication " +
                "is not supported on this system.");
        }

        if (agentId == Guid.Empty)
        {
            throw new ArgumentException(
                "Invalid AgentId.");
        }

        var directory =
            NodivraAgentIdentity.GetDirectory(
                configuration);

        Directory.CreateDirectory(directory);

        var path = Path.Combine(
            directory,
            $"agent-pqc-{agentId:D}.seed");

        var entropy = agentId.ToByteArray();

        if (!File.Exists(path))
        {
            CreatePrivateSeed(
                path,
                entropy);
        }

        var seed = ProtectedData.Unprotect(
            File.ReadAllBytes(path),
            entropy,
            DataProtectionScope.CurrentUser);

        try
        {
            if (seed.Length !=
                NodivraAgentPqcProtocol.PrivateSeedSize)
            {
                throw new CryptographicException(
                    "NODIVRA | Invalid stored Agent PQC seed.");
            }

            var key = MLDsa.ImportMLDsaPrivateSeed(
                MLDsaAlgorithm.MLDsa65,
                seed);

            return new NodivraAgentPqcIdentity(
                agentId,
                key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    // ==================================================
    // SECURE PRIVATE KEY STORAGE
    // ==================================================

    private static void CreatePrivateSeed(
        string path,
        byte[] entropy)
    {
        var seed = RandomNumberGenerator.GetBytes(
            NodivraAgentPqcProtocol.PrivateSeedSize);

        var temporaryPath =
            path + "." +
            Guid.NewGuid().ToString("N") +
            ".tmp";

        try
        {
            var protectedSeed =
                ProtectedData.Protect(
                    seed,
                    entropy,
                    DataProtectionScope.CurrentUser);

            using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None))
            {
                stream.Write(protectedSeed);

                stream.Flush(flushToDisk: true);
            }

            try
            {
                File.Move(
                    temporaryPath,
                    path);
            }
            catch (IOException)
                when (File.Exists(path))
            {
                // Another process already provisioned
                // the Agent signing key.
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);

            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }
    }

    // ==================================================
    // ENROLLMENT PROOF OF POSSESSION
    // ==================================================

    public void AddEnrollmentProof(
        AgentEnrollmentRequest request)
    {
        if (request.AgentId != _agentId)
        {
            throw new CryptographicException(
                "NODIVRA | Agent identity mismatch.");
        }

        request.PqcPublicKey =
            GetPublicKey();

        var data =
            request.GetPqcEnrollmentBinding();

        request.PqcEnrollmentSignature =
            Sign(data);
    }

    // ==================================================
    // DIGITAL SIGNATURE
    // ==================================================

    public byte[] Sign(byte[] data)
    {
        return _privateKey.SignData(data);
    }

    // ==================================================
    // DISPOSE
    // ==================================================

    public void Dispose()
    {
        _privateKey.Dispose();
    }
}

#pragma warning restore SYSLIB5006
