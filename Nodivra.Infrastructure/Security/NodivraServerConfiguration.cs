using Microsoft.Extensions.Configuration;
using Nodivra.Infrastructure.Data;

namespace Nodivra.Infrastructure.Security;

public static class NodivraServerConfiguration
{
    public static void Load(
        ConfigurationManager configuration,
        string path,
        bool isWeb,
        bool databaseSetupOnly = false)
    {
        // Load installed configuration with priority
        // over the normal application defaults.

        configuration.AddJsonFile(
            path,
            optional: false,
            reloadOnChange: false);

        var provider =
            ((IConfigurationRoot)configuration)
                .Providers.Last();

        // ==============================================
        // REQUIRE EXPLICIT DATABASE CONFIGURATION
        // ==============================================

        RequireValue(
            provider,
            "ConnectionStrings:NodivraDatabase");

        NodivraProductionDatabasePolicy.Validate(
            configuration.GetConnectionString(
                "NodivraDatabase"));

        // Database setup does not require a web server,
        // TLS certificate or JWT signing key.

        if (databaseSetupOnly)
        {
            return;
        }

        // ==============================================
        // EXPLICIT HTTPS SERVER ENDPOINT
        // ==============================================

        var endpointUrl = RequireValue(
            provider,
            "Kestrel:Endpoints:Https:Url");

        if (!Uri.TryCreate(
                endpointUrl,
                UriKind.Absolute,
                out var endpoint) ||

            endpoint.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException(
                "NODIVRA | Production requires " +
                "an explicit HTTPS endpoint.");
        }

        var endpoints =
            configuration
                .GetSection("Kestrel:Endpoints")
                .GetChildren()
                .ToArray();

        if (endpoints.Length != 1 ||
            !string.Equals(
                endpoints[0].Key,
                "Https",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "NODIVRA | Unexpected production " +
                "Kestrel endpoints.");
        }

        // Keep TLS and certificate configuration
        // under the existing central security policy.

        if (endpoints[0].GetChildren().Any(
                setting =>
                    !string.Equals(
                        setting.Key,
                        "Url",
                        StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException(
                "NODIVRA | Endpoint-specific security " +
                "overrides are not permitted.");
        }

        // ==============================================
        // REQUIRE EXPLICIT CERTIFICATE CONFIGURATION
        // ==============================================

        RequireValue(
    provider,
    "Kestrel:Certificates:Default:Subject");

        RequireValue(
            provider,
            "Kestrel:Certificates:Default:Store");

        RequireValue(
            provider,
            "Kestrel:Certificates:Default:Location");


        // ======================================================
        // EXPLICIT PRODUCTION CERTIFICATE IDENTIFICATION
        // ======================================================

        RequireValue(
            provider,
            "Tls:CertificateDnsName");

        RequireValue(
            provider,
            "Tls:CertificateSha256");

        // Require explicit installed renewal authorization.
        // An empty string means no replacement is pending.

        if (!provider.TryGet(
                "Tls:PendingCertificateSha256",
                out var pendingCertificate) ||

            pendingCertificate is null)
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Installed certificate " +
                "renewal authorization is missing.");
        }

        pendingCertificate =
            pendingCertificate.Trim();

        if (pendingCertificate.Length != 0 &&
            (pendingCertificate.Length != 64 ||
             !pendingCertificate.All(Uri.IsHexDigit)))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Invalid pending certificate " +
                "SHA-256 fingerprint.");
        }


        // ==============================================
        // WEB TO API CONNECTION
        // ==============================================

        if (isWeb)
        {
            RequireValue(
                provider,
                "Api:BaseUrl");
        }
    }

    private static string RequireValue(
        IConfigurationProvider provider,
        string key)
    {
        if (!provider.TryGet(
                key,
                out var value) ||

            string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidOperationException(
                $"NODIVRA | Required installed " +
                $"configuration is missing: {key}");
        }

        return value;
    }
}