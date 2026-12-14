
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Nodivra.Infrastructure.Security;

#pragma warning disable SYSLIB5006

public sealed class NodivraPqcJwtKeyStore : IDisposable
{
    private readonly bool _signing;
    private readonly object _sync = new();

    private readonly string _directory;
    private readonly string _ringPath;
    private readonly string _legacyPrivatePath;
    private readonly string _legacyPublicPath;

    private readonly FileStream? _writerLock;

    public sealed record KeyEntry(
        string KeyId,
        byte[] PublicKey,
        DateTimeOffset CreatedUtc,
        DateTimeOffset? AcceptUntilUtc);

    public sealed record KeyRing(
        KeyEntry Current,
        KeyEntry[] Previous);

    // ==================================================
    // CONSTRUCTOR
    // ==================================================

    public NodivraPqcJwtKeyStore(bool signing)
    {
        if (!OperatingSystem.IsWindows() ||
            !MLDsa.IsSupported)
        {
            throw new PlatformNotSupportedException(
                "NODIVRA | ML-DSA is not supported.");
        }

        _signing = signing;

        _directory = Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData),
            "Nodivra.Development",
            "PQC");

        _ringPath = Path.Combine(
            _directory, "jwt-keyring.json");

        _legacyPrivatePath = Path.Combine(
            _directory, "jwt-mldsa65.private");

        _legacyPublicPath = Path.Combine(
            _directory, "jwt-mldsa65.public");

        if (_signing)
        {
            Directory.CreateDirectory(_directory);

            _writerLock = new FileStream(
                Path.Combine(_directory, "rotation.lock"),
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.None);
        }
    }

    // ==================================================
    // KEY IDENTIFICATION
    // ==================================================

    private static string GetKeyId(byte[] publicKey)
    {
        return Convert.ToHexString(
            SHA256.HashData(publicKey));
    }

    private static bool IsValidKeyId(string? keyId)
    {
        return keyId is { Length: 64 } &&
               keyId.All(Uri.IsHexDigit);
    }

    private string GetPrivatePath(string keyId)
    {
        if (!IsValidKeyId(keyId))
        {
            throw new CryptographicException(
                "NODIVRA | Invalid key identifier.");
        }

        return Path.Combine(
            _directory, $"jwt-{keyId}.seed");
    }

    // ==================================================
    // ATOMIC FILE STORAGE
    // ==================================================

    private static void WriteAtomic(
        string path,
        byte[] content)
    {
        var temporaryPath =
            path + "." +
            Guid.NewGuid().ToString("N") +
            ".tmp";

        try
        {
            using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }

            File.Move(
                temporaryPath,
                path,
                overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }
    }

    private KeyRing? ReadRing()
    {
        try
        {
            using var stream = new FileStream(
                _ringPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);

            var ring =
                JsonSerializer.Deserialize<KeyRing>(stream);

            if (ring is null ||
                ring.Current is null ||
                ring.Previous is null)
            {
                throw new CryptographicException(
                    "NODIVRA | Invalid JWT keyring.");
            }

            return ring;
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
    }

    private void PublishRing(KeyRing ring)
    {
        WriteAtomic(
            _ringPath,
            JsonSerializer.SerializeToUtf8Bytes(ring));
    }

    // ==================================================
    // KEY GENERATION
    // ==================================================

    private KeyEntry CreateKey(
        byte[] seed,
        DateTimeOffset createdUtc,
        byte[]? expectedPublicKey = null)
    {
        using var nativeKey =
            MLDsa.ImportMLDsaPrivateSeed(
                MLDsaAlgorithm.MLDsa65,
                seed);

        var publicKey =
            nativeKey.ExportMLDsaPublicKey();

        if (expectedPublicKey is not null &&
            !CryptographicOperations.FixedTimeEquals(
                publicKey,
                expectedPublicKey))
        {
            throw new CryptographicException(
                "NODIVRA | ML-DSA key mismatch.");
        }

        var keyId = GetKeyId(publicKey);

        var protectedSeed =
            ProtectedData.Protect(
                seed,
                null,
                DataProtectionScope.CurrentUser);

        WriteAtomic(
            GetPrivatePath(keyId),
            protectedSeed);

        return new KeyEntry(
            keyId,
            publicKey,
            createdUtc,
            null);
    }

    private KeyEntry GenerateKey(
        DateTimeOffset now)
    {
        var seed =
            RandomNumberGenerator.GetBytes(32);

        try
        {
            return CreateKey(seed, now);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    // ==================================================
    // MIGRATION FROM PHASE 2
    // ==================================================

    private KeyRing InitializeRing(
        DateTimeOffset now)
    {
        KeyEntry current;

        if (File.Exists(_legacyPrivatePath))
        {
            var seed = ProtectedData.Unprotect(
                File.ReadAllBytes(_legacyPrivatePath),
                null,
                DataProtectionScope.CurrentUser);

            try
            {
                var expectedPublicKey =
                    File.Exists(_legacyPublicPath)
                        ? File.ReadAllBytes(_legacyPublicPath)
                        : null;

                current = CreateKey(
                    seed,
                    now,
                    expectedPublicKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }
        else
        {
            if (File.Exists(_legacyPublicPath))
            {
                throw new CryptographicException(
                    "NODIVRA | Existing private key missing.");
            }

            if (Directory.EnumerateFiles(
                    _directory, "jwt-*.seed").Any())
            {
                throw new CryptographicException(
                    "NODIVRA | Existing JWT keyring missing.");
            }

            current = GenerateKey(now);
        }

        var ring = new KeyRing(
            current,
            Array.Empty<KeyEntry>());

        PublishRing(ring);

        return ring;
    }

    // ==================================================
    // AUTOMATIC KEY ROTATION
    // ==================================================

    public string? RotateIfDue()
    {
        if (!_signing)
        {
            throw new InvalidOperationException(
                "Only Nodivra.Web may rotate JWT keys.");
        }

        lock (_sync)
        {
            var now = DateTimeOffset.UtcNow;

            var ring = ReadRing();

            if (ring is null)
            {
                ring = InitializeRing(now);

                CleanupPrivateKeys(ring);

                return ring.Current.KeyId;
            }

            // Verify that the current signing key is valid
            // before rotating or removing any old keys.

            using (var currentKey =
                LoadSigningKey(ring.Current))
            {
                // Successfully loaded and verified.
            }

            var previous = ring.Previous
                .Where(key =>
                    key.AcceptUntilUtc is { } expires &&
                    expires > now)
                .ToList();

            string? rotatedKeyId = null;

            if (now - ring.Current.CreatedUtc >=
                NodivraCryptoPolicy.PqcKeyRotationInterval)
            {
                var newKey = GenerateKey(now);

                previous.Add(
                    ring.Current with
                    {
                        AcceptUntilUtc =
                            now +
                            NodivraCryptoPolicy.PqcKeyOverlap
                    });

                ring = new KeyRing(
                    newKey,
                    previous.ToArray());

                // Publish the new public key before signing.
                PublishRing(ring);

                rotatedKeyId = newKey.KeyId;
            }
            else if (previous.Count != ring.Previous.Length)
            {
                ring = ring with
                {
                    Previous = previous.ToArray()
                };

                PublishRing(ring);
            }

            CleanupPrivateKeys(ring);

            return rotatedKeyId;
        }
    }

    // ==================================================
    // REMOVE RETIRED PRIVATE KEYS
    // ==================================================

    private void CleanupPrivateKeys(KeyRing ring)
    {
        var activePath =
            GetPrivatePath(ring.Current.KeyId);

        if (!File.Exists(activePath))
        {
            throw new CryptographicException(
                "NODIVRA | Active JWT private key missing.");
        }

        foreach (var path in Directory.EnumerateFiles(
            _directory, "jwt-*.seed"))
        {
            var name =
                Path.GetFileNameWithoutExtension(path);

            if (!name.StartsWith(
                    "jwt-", StringComparison.Ordinal) ||
                !IsValidKeyId(name[4..]))
            {
                continue;
            }

            if (!string.Equals(
                    path,
                    activePath,
                    StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(path);
            }
        }

        // Remove legacy files only after successful migration.

        if (File.Exists(_legacyPrivatePath))
            File.Delete(_legacyPrivatePath);

        if (File.Exists(_legacyPublicPath))
            File.Delete(_legacyPublicPath);
    }

    // ==================================================
    // LOAD THE CURRENT SIGNING KEY
    // ==================================================

    private MLDsa LoadSigningKey(KeyEntry entry)
    {
        var seed = ProtectedData.Unprotect(
            File.ReadAllBytes(
                GetPrivatePath(entry.KeyId)),
            null,
            DataProtectionScope.CurrentUser);

        try
        {
            var key = MLDsa.ImportMLDsaPrivateSeed(
                MLDsaAlgorithm.MLDsa65,
                seed);

            try
            {
                var publicKey =
                    key.ExportMLDsaPublicKey();

                if (!string.Equals(
                        GetKeyId(publicKey),
                        entry.KeyId,
                        StringComparison.Ordinal) ||
                    !CryptographicOperations.FixedTimeEquals(
                        publicKey,
                        entry.PublicKey))
                {
                    throw new CryptographicException(
                        "NODIVRA | Invalid signing key.");
                }

                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    // ==================================================
    // IDENTITYMODEL SECURITY KEY
    // ==================================================

    private static MlDsaSecurityKey WrapKey(
        MLDsa nativeKey,
        string keyId)
    {
        return new MlDsaSecurityKey(nativeKey)
        {
            KeyId = keyId,

            CryptoProviderFactory =
                new CryptoProviderFactory
                {
                    CacheSignatureProviders = false
                }
        };
    }

    // ==================================================
    // JWT SIGNING
    // ==================================================

    public string Sign(
        Func<SigningCredentials, string> createToken)
    {
        if (!_signing)
        {
            throw new InvalidOperationException(
                "JWT signing is not permitted.");
        }

        lock (_sync)
        {
            var ring = ReadRing()
                ?? throw new CryptographicException(
                    "NODIVRA | JWT keyring missing.");

            using var nativeKey =
                LoadSigningKey(ring.Current);

            using var securityKey = WrapKey(
                nativeKey,
                ring.Current.KeyId);

            var credentials = new SigningCredentials(
                securityKey,
                NodivraCryptoPolicy.PqcSignatureAlgorithm);

            return createToken(credentials);
        }
    }

    // ==================================================
    // JWT PUBLIC KEY VALIDATION
    // ==================================================

    public IEnumerable<SecurityKey> Resolve(
        string? keyId,
        Action<IDisposable> registerForDisposal)
    {
        if (_signing || !IsValidKeyId(keyId))
            return Array.Empty<SecurityKey>();

        var ring = ReadRing();

        if (ring is null)
            return Array.Empty<SecurityKey>();

        var now = DateTimeOffset.UtcNow;

        KeyEntry? entry = string.Equals(
            ring.Current.KeyId,
            keyId,
            StringComparison.Ordinal)
                ? ring.Current
                : ring.Previous.FirstOrDefault(key =>
                    string.Equals(
                        key.KeyId,
                        keyId,
                        StringComparison.Ordinal) &&
                    key.AcceptUntilUtc is { } expires &&
                    expires > now);

        if (entry is null)
            return Array.Empty<SecurityKey>();

        if (!string.Equals(
                GetKeyId(entry.PublicKey),
                entry.KeyId,
                StringComparison.Ordinal))
        {
            return Array.Empty<SecurityKey>();
        }

        var nativeKey = MLDsa.ImportMLDsaPublicKey(
            MLDsaAlgorithm.MLDsa65,
            entry.PublicKey);

        MlDsaSecurityKey? securityKey = null;

        try
        {
            securityKey = WrapKey(
                nativeKey,
                entry.KeyId);

            registerForDisposal(nativeKey);
            registerForDisposal(securityKey);

            return new SecurityKey[]
            {
                securityKey
            };
        }
        catch
        {
            securityKey?.Dispose();
            nativeKey.Dispose();

            throw;
        }
    }

    // ==================================================
    // DISPOSE
    // ==================================================

    public void Dispose()
    {
        _writerLock?.Dispose();
    }
}
