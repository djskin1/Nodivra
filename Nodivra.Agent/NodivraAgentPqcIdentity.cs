
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Nodivra.Shared;

namespace Nodivra.Agent;

#pragma warning disable SYSLIB5006

public sealed class NodivraAgentPqcIdentity : IDisposable
{
    private MLDsa _privateKey;

    private readonly Guid _agentId;

    private readonly string _activePath;

    private readonly string _pendingPath;

    private readonly FileStream _identityLock;

    private bool _disposed;

    private NodivraAgentPqcIdentity(
        Guid agentId,
        MLDsa privateKey,
        string activePath,
        string pendingPath,
        FileStream identityLock)
    {
        _agentId = agentId;
        _privateKey = privateKey;
        _activePath = activePath;
        _pendingPath = pendingPath;
        _identityLock = identityLock;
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

        var activePath = Path.Combine(
            directory,
            $"agent-pqc-{agentId:D}.seed");

        var pendingPath = Path.Combine(
            directory,
            $"agent-pqc-{agentId:D}.pending");

        var lockPath = Path.Combine(
            directory,
            $"agent-pqc-{agentId:D}.lock");

        // Prevent simultaneous Agent identity changes.

        var identityLock = new FileStream(
            lockPath,
            FileMode.OpenOrCreate,
            FileAccess.ReadWrite,
            FileShare.None);

        MLDsa? privateKey = null;

        try
        {
            if (!File.Exists(activePath))
            {
                if (File.Exists(pendingPath))
                {
                    throw new CryptographicException(
                        "NODIVRA | Active Agent key missing " +
                        "during pending rotation.");
                }

                CreatePrivateSeed(
                    activePath,
                    agentId.ToByteArray());
            }

            privateKey = LoadPrivateKey(
                activePath,
                agentId);

            return new NodivraAgentPqcIdentity(
                agentId,
                privateKey,
                activePath,
                pendingPath,
                identityLock);
        }
        catch
        {
            privateKey?.Dispose();
            identityLock.Dispose();

            throw;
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
                // Existing identity must be preserved.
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
    // LOAD PROTECTED PRIVATE KEY
    // ==================================================

    private static MLDsa LoadPrivateKey(
        string path,
        Guid agentId)
    {
        var seed = ProtectedData.Unprotect(
            File.ReadAllBytes(path),
            agentId.ToByteArray(),
            DataProtectionScope.CurrentUser);

        try
        {
            if (seed.Length !=
                NodivraAgentPqcProtocol.PrivateSeedSize)
            {
                throw new CryptographicException(
                    "NODIVRA | Invalid stored Agent PQC seed.");
            }

            return MLDsa.ImportMLDsaPrivateSeed(
                MLDsaAlgorithm.MLDsa65,
                seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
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
    // ROTATION STATUS
    // ==================================================

    public bool HasPendingRotation =>
        File.Exists(_pendingPath);

    public bool IsRotationDue()
    {
        var createdUtc =
            File.GetLastWriteTimeUtc(_activePath);

        return DateTime.UtcNow - createdUtc >=
            NodivraAgentPqcRotationProtocol
                .RotationInterval;
    }

    // ==================================================
    // AUTOMATIC KEY ROTATION
    // ==================================================

    public async Task<bool> TryRotateAsync(
        HttpClient client,
        ILogger logger,
        bool allowNewRotation,
        CancellationToken cancellationToken)
    {
        // Resume an interrupted rotation first.

        if (!HasPendingRotation)
        {
            if (!allowNewRotation ||
                !IsRotationDue())
            {
                return true;
            }

            logger.LogInformation(
                "NODIVRA PQC | Agent key rotation started | " +
                "Old KeyId: {KeyId}",
                GetKeyId());

            // Persist the replacement key BEFORE
            // contacting the API.

            CreatePrivateSeed(
                _pendingPath,
                _agentId.ToByteArray());
        }
        else
        {
            logger.LogInformation(
                "NODIVRA PQC | Resuming pending Agent key rotation.");
        }

        MLDsa? pendingKey =
            LoadPrivateKey(
                _pendingPath,
                _agentId);

        try
        {
            var oldKeyId =
                Convert.FromHexString(
                    GetKeyId());

            var newPublicKey =
                pendingKey.ExportMLDsaPublicKey();

            var newKeyId =
                SHA256.HashData(newPublicKey);

            if (CryptographicOperations.FixedTimeEquals(
                    oldKeyId,
                    newKeyId))
            {
                throw new CryptographicException(
                    "NODIVRA | Replacement key equals active key.");
            }

            var timestamp =
                DateTimeOffset.UtcNow
                    .ToUnixTimeSeconds();

            var signingData =
                NodivraAgentPqcRotationProtocol
                    .CreateRotationData(
                        _agentId,
                        oldKeyId,
                        newPublicKey,
                        timestamp);

            // Prove possession of BOTH private keys.

            var request = new AgentPqcRotationRequest
            {
                AgentId = _agentId,

                Timestamp = timestamp,

                OldKeyId = oldKeyId,

                NewPublicKey = newPublicKey,

                OldSignature =
                    _privateKey.SignData(
                        signingData),

                NewSignature =
                    pendingKey.SignData(
                        signingData)
            };

            using var response =
                await client.PostAsJsonAsync(
                    NodivraAgentPqcRotationProtocol
                        .RotationPath,
                    request,
                    cancellationToken);

            if (response.StatusCode !=
                HttpStatusCode.NoContent)
            {
                // Keep both keys for a safe retry.

                logger.LogWarning(
                    "NODIVRA PQC | Agent key rotation not confirmed | " +
                    "HTTP {StatusCode}",
                    (int)response.StatusCode);

                return false;
            }

            // The API has confirmed that the replacement
            // public key is registered.

            // Both files are located in the same directory.
            // Promote the pending key to the active key.

            File.Move(
                _pendingPath,
                _activePath,
                overwrite: true);

            var previousKey =
                _privateKey;

            _privateKey =
                pendingKey;

            pendingKey = null;

            previousKey.Dispose();

            logger.LogInformation(
                "NODIVRA PQC | ML-DSA-65 AGENT KEY ROTATION SUCCESS | " +
                "Old KeyId: {OldKeyId} | New KeyId: {NewKeyId}",
                Convert.ToHexString(oldKeyId),
                GetKeyId());

            return true;
        }
        finally
        {
            pendingKey?.Dispose();
        }
    }

    // ==================================================
    // DISPOSE
    // ==================================================

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;

        try
        {
            _privateKey.Dispose();
        }
        finally
        {
            _identityLock.Dispose();
        }
    }
}

#pragma warning restore SYSLIB5006
