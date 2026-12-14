
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace Nodivra.Infrastructure.Security;

#pragma warning disable SYSLIB5006

public sealed class NodivraPqcJwtKeyStore : IDisposable
{
    private readonly bool _signing;
    private readonly object _sync = new();

    private readonly string _directory;
    private readonly string _privatePath;
    private readonly string _publicPath;

    private MLDsa? _nativeKey;
    private MlDsaSecurityKey? _securityKey;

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

        _privatePath = Path.Combine(
            _directory, "jwt-mldsa65.private");

        _publicPath = Path.Combine(
            _directory, "jwt-mldsa65.public");
    }

    public SecurityKey GetKey()
    {
        lock (_sync)
        {
            if (_securityKey is not null)
                return _securityKey;

            var key = _signing
                ? LoadOrCreatePrivateKey()
                : LoadPublicKey();

            try
            {
                var publicBytes =
                    key.ExportMLDsaPublicKey();

                var securityKey = new MlDsaSecurityKey(key)
                {
                    KeyId = Convert.ToHexString(
                        SHA256.HashData(publicBytes))
                };

                _nativeKey = key;
                _securityKey = securityKey;

                return securityKey;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }
    }

    public IEnumerable<SecurityKey> Resolve(string? keyId)
    {
        if (_signing ||
            string.IsNullOrWhiteSpace(keyId))
        {
            return Array.Empty<SecurityKey>();
        }

        try
        {
            var key = GetKey();

            return string.Equals(
                key.KeyId,
                keyId,
                StringComparison.Ordinal)
                ? new[] { key }
                : Array.Empty<SecurityKey>();
        }
        catch (FileNotFoundException)
        {
            return Array.Empty<SecurityKey>();
        }
        catch (DirectoryNotFoundException)
        {
            return Array.Empty<SecurityKey>();
        }
    }

    private MLDsa LoadOrCreatePrivateKey()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        Directory.CreateDirectory(_directory);

        if (!File.Exists(_privatePath))
        {
            if (File.Exists(_publicPath))
            {
                throw new InvalidOperationException(
                    "NODIVRA | ML-DSA private key missing.");
            }

            var newSeed =
                RandomNumberGenerator.GetBytes(32);

            try
            {
                using var testKey =
                    MLDsa.ImportMLDsaPrivateSeed(
                        MLDsaAlgorithm.MLDsa65,
                        newSeed);

                var protectedSeed =
                    ProtectedData.Protect(
                        newSeed,
                        null,
                        DataProtectionScope.CurrentUser);

                WriteNewFile(
                    _privatePath,
                    protectedSeed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(
                    newSeed);
            }
        }

        var seed = ProtectedData.Unprotect(
            File.ReadAllBytes(_privatePath),
            null,
            DataProtectionScope.CurrentUser);

        try
        {
            var key = MLDsa.ImportMLDsaPrivateSeed(
                MLDsaAlgorithm.MLDsa65,
                seed);

            try
            {
                var publicBytes =
                    key.ExportMLDsaPublicKey();

                WriteNewFile(
                    _publicPath,
                    publicBytes);

                var storedPublicBytes =
                    File.ReadAllBytes(_publicPath);

                if (!CryptographicOperations.FixedTimeEquals(
                        publicBytes,
                        storedPublicBytes))
                {
                    throw new CryptographicException(
                        "NODIVRA | ML-DSA key mismatch.");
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

    private MLDsa LoadPublicKey()
    {
        return MLDsa.ImportMLDsaPublicKey(
            MLDsaAlgorithm.MLDsa65,
            File.ReadAllBytes(_publicPath));
    }

    private static void WriteNewFile(
        string path,
        byte[] content)
    {
        if (File.Exists(path))
            return;

        var temporaryPath =
            path + "." + Guid.NewGuid().ToString("N") + ".tmp";

        try
        {
            File.WriteAllBytes(
                temporaryPath,
                content);

            try
            {
                File.Move(
                    temporaryPath,
                    path);
            }
            catch (IOException) when (File.Exists(path))
            {
                // Another process already created the file.
            }
        }
        finally
        {
            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _securityKey?.Dispose();
            _nativeKey?.Dispose();

            _securityKey = null;
            _nativeKey = null;
        }
    }
}

#pragma warning restore SYSLIB5006
