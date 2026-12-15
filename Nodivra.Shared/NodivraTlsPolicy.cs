
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Nodivra.Shared;

public static class NodivraTlsPolicy
{
    // ==================================================
    // POST-QUANTUM TLS POLICY
    // ==================================================

    public const string RequireTls13ConfigurationKey =
        "Tls:RequireTls13";

    public const bool DefaultRequireTls13 = true;

    public const string PreferredKeyExchangeGroup =
        "X25519MLKEM768";

    public const string WindowsKeyExchangeGroup =
        "x25519_mlkem768";

    public const string PreferredCipherSuite =
        "TLS_AES_256_GCM_SHA384";

    public static readonly TimeSpan
        ProductionConnectionLifetime =
            TimeSpan.FromMinutes(5);

    // ==================================================
    // ALLOWED TLS PROTOCOLS
    // ==================================================

    public static SslProtocols GetProtocols(
        bool requireTls13)
    {
        return requireTls13
            ? SslProtocols.Tls13
            : SslProtocols.Tls12 |
              SslProtocols.Tls13;
    }

    // ==================================================
    // VALIDATE API CONNECTION
    // ==================================================

    public static Uri RequireHttpsUri(
        string? value)
    {
        if (!Uri.TryCreate(
                value,
                UriKind.Absolute,
                out var uri) ||

            uri.Scheme != Uri.UriSchemeHttps ||

            !string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | A valid HTTPS API URL is required.");
        }

        return uri;
    }

    // ==================================================
    // VALIDATE PRODUCTION API ORIGIN
    // ==================================================

    public static Uri RequireProductionApiOrigin(
        string? value)
    {
        var uri = RequireHttpsUri(value);

        if (uri.HostNameType != UriHostNameType.Dns ||

            string.Equals(
                uri.Host,
                "localhost",
                StringComparison.OrdinalIgnoreCase) ||

            uri.Host.EndsWith(
                ".",
                StringComparison.Ordinal) ||

            uri.Port is < 1 or > 65535 ||

            uri.AbsolutePath != "/" ||

            !string.IsNullOrEmpty(uri.Query) ||

            !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Production API requires " +
                "an explicit HTTPS DNS origin.");
        }

        return uri;
    }

    // ==================================================
    // PRODUCTION SERVER CERTIFICATE VALIDATION
    // ==================================================

    private static bool ValidateServerCertificate(
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors errors,
        string expectedDnsName,
        Action<string> writeLog)
    {
        // Never override Windows TLS validation errors.

        if (errors != SslPolicyErrors.None)
        {
            writeLog(
                "NODIVRA TLS | Server certificate rejected | " +
                $"Policy errors: {errors}");

            if (chain is not null)
            {
                foreach (var status in chain.ChainStatus)
                {
                    writeLog(
                        "NODIVRA TLS | Certificate chain status: " +
                        $"{status.Status}");
                }
            }

            return false;
        }

        if (certificate is not X509Certificate2
                serverCertificate ||
            chain is null)
        {
            writeLog(
                "NODIVRA TLS | Server certificate " +
                "or trust chain unavailable.");

            return false;
        }

        // Do not ignore certificate chain status errors.

        if (chain.ChainStatus.Any(status =>
                status.Status != X509ChainStatusFlags.NoError))
        {
            writeLog(
                "NODIVRA TLS | Certificate chain rejected.");

            return false;
        }

        // Require an exact DNS SAN match.
        // No wildcard or legacy Common Name fallback.

        if (!serverCertificate.MatchesHostname(
                expectedDnsName,
                allowWildcards: false,
                allowCommonName: false))
        {
            writeLog(
                "NODIVRA TLS | Exact certificate DNS " +
                "name validation failed.");

            return false;
        }

        // Require explicit TLS Server Authentication EKU.

        const string serverAuthentication =
            "1.3.6.1.5.5.7.3.1";

        var serverAuthenticationAllowed =
            serverCertificate.Extensions
                .OfType<X509EnhancedKeyUsageExtension>()
                .SelectMany(extension =>
                    extension.EnhancedKeyUsages.Cast<Oid>())
                .Any(oid =>
                    oid.Value == serverAuthentication);

        if (!serverAuthenticationAllowed)
        {
            writeLog(
                "NODIVRA TLS | Server Authentication " +
                "EKU missing.");

            return false;
        }

        // Reject CA certificates as server certificates.

        if (serverCertificate.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .Any(extension =>
                extension.CertificateAuthority))
        {
            writeLog(
                "NODIVRA TLS | CA certificate rejected " +
                "as server certificate.");

            return false;
        }

        var now = DateTime.UtcNow;

        if (now < serverCertificate.NotBefore.ToUniversalTime() ||
            now >= serverCertificate.NotAfter.ToUniversalTime())
        {
            writeLog(
                "NODIVRA TLS | Server certificate " +
                "is outside its validity period.");

            return false;
        }

        writeLog(
            "NODIVRA TLS | Server certificate DNS: " +
            expectedDnsName);

        writeLog(
            "NODIVRA TLS | Server certificate SHA-256: " +
            serverCertificate.GetCertHashString(
                HashAlgorithmName.SHA256));

        writeLog(
            "NODIVRA TLS | SERVER CERTIFICATE TRUST SUCCESS");

        return true;
    }

    // ==================================================
    // SECURE HTTP CLIENT HANDLER
    // ==================================================

    public static SocketsHttpHandler CreateApiHandler(
        bool requireTls13,
        Action<string> writeLog,
        bool disableTlsResumption = false,
        Uri? productionApiOrigin = null)
    {
        var production =
            productionApiOrigin is not null;

        string? expectedDnsName = null;

        if (production)
        {
            if (!requireTls13)
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Production requires TLS 1.3.");
            }

            var origin =
                RequireProductionApiOrigin(
                    productionApiOrigin!.AbsoluteUri);

            expectedDnsName = origin.IdnHost;
        }

        var sslOptions =
            new SslClientAuthenticationOptions
            {
                EnabledSslProtocols =
                    GetProtocols(requireTls13),

                AllowTlsResume =
                    !production &&
                    !disableTlsResumption,

                CertificateRevocationCheckMode =
                    production
                        ? X509RevocationMode.Online
                        : X509RevocationMode.NoCheck
            };

        if (expectedDnsName is not null)
        {
            var certificateDnsName = expectedDnsName;

            sslOptions.RemoteCertificateValidationCallback =
                (_, certificate, chain, errors) =>
                    ValidateServerCertificate(
                        certificate,
                        chain,
                        errors,
                        certificateDnsName,
                        writeLog);
        }

        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,

            PooledConnectionLifetime =
                production
                    ? ProductionConnectionLifetime
                    : Timeout.InfiniteTimeSpan,

            SslOptions = sslOptions,

            PlaintextStreamFilter =
                (context, cancellationToken) =>
                {
                    if (context.PlaintextStream
                        is not SslStream tls)
                    {
                        if (requireTls13)
                        {
                            throw new AuthenticationException(
                                "NODIVRA TLS | Unable to verify TLS connection.");
                        }

                        writeLog(
                            "NODIVRA TLS | Connection details unavailable.");

                        return ValueTask.FromResult(
                            context.PlaintextStream);
                    }

                    if (requireTls13 &&
                        tls.SslProtocol != SslProtocols.Tls13)
                    {
                        throw new AuthenticationException(
                            "NODIVRA TLS | TLS 1.3 is required.");
                    }

                    writeLog(
                        "NODIVRA TLS | CONNECTION ESTABLISHED | " +
                        $"Protocol: {tls.SslProtocol} | " +
                        $"CipherSuite: {tls.NegotiatedCipherSuite}");

                    writeLog(
                        "NODIVRA TLS | Negotiated key exchange group: " +
                        "Independent verification required");

                    return ValueTask.FromResult(
                        context.PlaintextStream);
                }
        };
    }
}