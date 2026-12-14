using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using System.Security.Cryptography;

namespace Nodivra.Infrastructure.Security;

public static class NodivraJwtKeyStore
{
    private const string ConfigurationKey = "Security:ApiJwtSigningKey";

    public static byte[] Load(IConfiguration configuration, bool isDevelopment)
    {
        var configuredKey = configuration[ConfigurationKey];

        if(!string.IsNullOrWhiteSpace(configuredKey))
        {
            return Validate(Convert.FromBase64String(configuredKey));
        }

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Nodivra Windows key storage required windows.");
        }

        var root = Environment.GetFolderPath(isDevelopment ? Environment.SpecialFolder.LocalApplicationData : Environment.SpecialFolder.CommonApplicationData);
        var directory = Path.Combine(root, isDevelopment ? "Nodivra.Development" : "Nodivra.Security");
        var path = Path.Combine(directory, "jwt-singing.key");
        var scope = isDevelopment ? DataProtectionScope.CurrentUser : DataProtectionScope.LocalMachine;

        if (isDevelopment && !File.Exists(path))
        {
            Directory.CreateDirectory(directory);
            var key = RandomNumberGenerator.GetBytes(NodivraCryptoPolicy.JwtKeySizeBytes);
            var temporaryPath = Path.Combine(directory, $"{Guid.NewGuid():N}.tmp");
            try
            {
                var protectedKey = ProtectedData.Protect(key, null, scope);
                File.WriteAllBytes(temporaryPath, protectedKey);

                try
                {
                    File.Move(temporaryPath, path);
                } catch(IOException ex) when (ex.HResult == unchecked((int)0x80070050) || ex.HResult == unchecked((int)0x800700B7))
                {
                    if(!File.Exists(path))
                    {
                        throw;
                    }

                    var existingKey = Validate(ProtectedData.Unprotect(File.ReadAllBytes(path), null, scope));
                    Console.WriteLine("Nodivra JWT | Existing signing key Validated");
                    return existingKey;
                }
            }finally
            {
                CryptographicOperations.ZeroMemory(key);

                if(File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
        }

        if (!File.Exists(path))
        {
            throw new InvalidOperationException("Nodivra security has not been provisioned.");
        }

        return Validate(ProtectedData.Unprotect(File.ReadAllBytes(path), null, scope));
    }

    private static byte[] Validate(byte[] key)
    {
        if (key.Length < NodivraCryptoPolicy.JwtKeySizeBytes)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new InvalidOperationException("Nodivra JWT signing key is too short.");
        }

        return key;
    }
}
