using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using System.Security.Cryptography;

namespace Nodivra.Infrastructure.Security;

public static class NodivraDataProtectionConfiguration
{
    // ==================================================
    // DATA PROTECTION REGISTRATION
    // ==================================================

    public static void Configure(
        IServiceCollection services,
        string applicationName,
        bool isDevelopment,
        string? productionDirectory = null)
    {
        var protection =
            services.AddDataProtection()
                .SetApplicationName(applicationName);

        if (isDevelopment)
        {
            // Preserve all existing development keys
            // and protected data.

            return;
        }

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "NODIVRA | Windows DPAPI required.");
        }

        if (string.IsNullOrWhiteSpace(
                productionDirectory) ||

            !Path.IsPathFullyQualified(
                productionDirectory) ||

            !Directory.Exists(
                productionDirectory))
        {
            throw new InvalidOperationException(
                "NODIVRA DATA PROTECTION | " +
                "Production storage has not been provisioned.");
        }

        protection
            .PersistKeysToFileSystem(
                new DirectoryInfo(
                    productionDirectory))

            .ProtectKeysWithDpapi();

        Console.WriteLine(
            "NODIVRA DATA PROTECTION | " +
            "Persistent storage configured");

        Console.WriteLine(
            "NODIVRA DATA PROTECTION | " +
            "Encryption: DPAPI CurrentUser");
    }

    // ==================================================
    // PRODUCTION STARTUP SELF-TEST
    // ==================================================

    public static void Validate(
        IServiceProvider services,
        string directory,
        ILogger logger)
    {
        var provider =
            services.GetRequiredService<
                IDataProtectionProvider>();

        var protector =
            provider.CreateProtector(
                "Nodivra.StartupProbe.v1");

        var original =
            Convert.ToHexString(
                RandomNumberGenerator.GetBytes(32));

        var protectedValue =
            protector.Protect(original);

        var recovered =
            protector.Unprotect(protectedValue);

        if (!string.Equals(
                original,
                recovered,
                StringComparison.Ordinal))
        {
            throw new CryptographicException(
                "NODIVRA DATA PROTECTION | Self-test failed.");
        }

        if (!Directory.EnumerateFiles(
                directory,
                "key-*.xml").Any())
        {
            throw new CryptographicException(
                "NODIVRA DATA PROTECTION | " +
                "Persistent key storage unavailable.");
        }

        logger.LogInformation(
            "NODIVRA DATA PROTECTION | SELF-TEST SUCCESS");

        logger.LogInformation(
            "NODIVRA DATA PROTECTION | " +
            "Persistent key files available");
    }
}
