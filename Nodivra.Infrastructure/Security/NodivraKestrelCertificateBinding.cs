using System.Diagnostics;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;

namespace Nodivra.Infrastructure.Security;

public sealed class NodivraKestrelCertificateBinding
    : IDisposable
{
    private readonly object _sync = new();

    private sealed record CertificateState(
        X509Certificate2 Certificate,
        long ValidatedAt,
        bool IsTrusted);

    private CertificateState? _active;

    private string? _certificateDnsName;

    private readonly List<X509Certificate2>
        _retiredCertificates = new();

    private bool _disposed;

    private const int MaxRetiredCertificates = 16;

    private static readonly TimeSpan
        MaximumValidationAge =
            TimeSpan.FromMinutes(15);

    // ==================================================
    // INITIALIZE VALIDATED PRODUCTION CERTIFICATE
    // ==================================================

    public void Initialize(
        IConfiguration configuration,
        Action<string> writeLog)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(
                _disposed, this);

            if (_active is not null)
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate already initialized.");
            }

            var dnsName =
                configuration["Tls:CertificateDnsName"]?.Trim();

            if (string.IsNullOrWhiteSpace(dnsName))
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate DNS name missing.");
            }

            var certificate =
                NodivraTlsCertificatePolicy
                    .LoadInstalledCertificate(
                        configuration,
                        writeLog);

            _certificateDnsName = dnsName;

            Volatile.Write(
                ref _active,
                new CertificateState(
                    certificate,
                    Stopwatch.GetTimestamp(),
                    true));

            writeLog(
                "NODIVRA TLS | Kestrel certificate SHA-256: " +
                certificate.GetCertHashString(
                    HashAlgorithmName.SHA256));

            writeLog(
                "NODIVRA TLS | Explicit certificate binding SUCCESS");
        }
    }

    // ==================================================
    // ACTIVE CERTIFICATE STATUS
    // ==================================================

    public (string Sha256, DateTime ExpiresUtc)
        GetCertificateStatus()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(
                _disposed, this);

            var current = _active
                ?? throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate not initialized.");

            return
            (
                current.Certificate.GetCertHashString(
                    HashAlgorithmName.SHA256),

                current.Certificate.NotAfter
                    .ToUniversalTime()
            );
        }
    }

    // ==================================================
    // PERIODIC ACTIVE CERTIFICATE VALIDATION
    // ==================================================

    public void RevalidateActiveCertificate(
        Action<string> writeLog)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(
                _disposed, this);

            var current = _active
                ?? throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate not initialized.");

            try
            {
                var dnsName = _certificateDnsName
                    ?? throw new InvalidOperationException(
                        "NODIVRA TLS | Certificate DNS name missing.");

                NodivraTlsCertificatePolicy
                    .ValidateCertificate(
                        current.Certificate,
                        dnsName,
                        writeLog);

                Volatile.Write(
                    ref _active,
                    new CertificateState(
                        current.Certificate,
                        Stopwatch.GetTimestamp(),
                        true));
            }
            catch
            {
                // Fail closed after a failed validation.
                // Keep the certificate object available
                // for a later revalidation or replacement.

                Volatile.Write(
                    ref _active,
                    current with
                    {
                        IsTrusted = false
                    });

                throw;
            }

            if (!current.IsTrusted)
            {
                writeLog(
                    "NODIVRA TLS | CERTIFICATE TRUST RESTORED");
            }

            writeLog(
                "NODIVRA TLS | ACTIVE CERTIFICATE REVALIDATION SUCCESS");
        }
    }

    // ==================================================
    // CONTROLLED CERTIFICATE RENEWAL
    // ==================================================

    public bool RenewIfApproved(
        IConfiguration configuration,
        string approvedFingerprint,
        Action<string> writeLog)
    {
        if (approvedFingerprint is not { Length: 64 } ||
            !approvedFingerprint.All(Uri.IsHexDigit))
        {
            throw new CryptographicException(
                "NODIVRA TLS | Invalid renewal fingerprint.");
        }

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(
                _disposed, this);

            var current = _active
                ?? throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate not initialized.");

            var currentFingerprint =
                current.Certificate.GetCertHashString(
                    HashAlgorithmName.SHA256);

            if (string.Equals(
                    currentFingerprint,
                    approvedFingerprint,
                    StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (_retiredCertificates.Count >=
                MaxRetiredCertificates)
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate retention limit " +
                    "reached. Controlled service restart required.");
            }

            var configuredDnsName =
                configuration["Tls:CertificateDnsName"]?.Trim();

            if (!string.Equals(
                    configuredDnsName,
                    _certificateDnsName,
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Runtime certificate DNS " +
                    "changes are not permitted.");
            }

            writeLog(
                "NODIVRA TLS | Validating replacement certificate.");

            var replacement =
                NodivraTlsCertificatePolicy
                    .LoadInstalledCertificate(
                        configuration,
                        writeLog,
                        approvedFingerprint);

            var activated = false;

            try
            {
                if (replacement.NotAfter.ToUniversalTime() <=
                    current.Certificate.NotAfter.ToUniversalTime())
                {
                    throw new CryptographicException(
                        "NODIVRA TLS | Replacement certificate " +
                        "must have a later expiration date.");
                }

                var replacementState =
                    new CertificateState(
                        replacement,
                        Stopwatch.GetTimestamp(),
                        true);

                // Keep previous certificate objects alive
                // while TLS connections may reference them.

                _retiredCertificates.Add(
                    current.Certificate);

                Volatile.Write(
                    ref _active,
                    replacementState);

                activated = true;

                writeLog(
                    "NODIVRA TLS | Previous SHA-256: " +
                    currentFingerprint);

                writeLog(
                    "NODIVRA TLS | New SHA-256: " +
                    replacement.GetCertHashString(
                        HashAlgorithmName.SHA256));

                writeLog(
                    "NODIVRA TLS | New certificate expires: " +
                    $"{replacement.NotAfter.ToUniversalTime():O}");

                writeLog(
                    "NODIVRA TLS | CERTIFICATE RENEWAL SUCCESS");

                return true;
            }
            finally
            {
                if (!activated)
                {
                    replacement.Dispose();
                }
            }
        }
    }

    // ==================================================
    // RETURN ONLY A CURRENTLY TRUSTED CERTIFICATE
    // ==================================================

    private X509Certificate2 GetCertificate()
    {
        var current =
            Volatile.Read(ref _active)

            ?? throw new AuthenticationException(
                "NODIVRA TLS | No validated server certificate.");

        if (!current.IsTrusted)
        {
            throw new AuthenticationException(
                "NODIVRA TLS | Active server certificate " +
                "is no longer trusted.");
        }

        if (Stopwatch.GetElapsedTime(
                current.ValidatedAt) >=
            MaximumValidationAge)
        {
            throw new AuthenticationException(
                "NODIVRA TLS | Certificate validation " +
                "has exceeded its maximum age.");
        }

        var certificate = current.Certificate;

        var now = DateTime.UtcNow;

        if (now < certificate.NotBefore.ToUniversalTime() ||
            now >= certificate.NotAfter.ToUniversalTime())
        {
            throw new AuthenticationException(
                "NODIVRA TLS | Active server certificate " +
                "is no longer valid.");
        }

        return certificate;
    }

    // ==================================================
    // EXPLICIT PRODUCTION HTTPS ENDPOINT
    // ==================================================

    public void Configure(
        KestrelServerOptions options,
        IConfiguration configuration)
    {
        var endpointUrl =
            configuration["Kestrel:Endpoints:Https:Url"];

        if (!Uri.TryCreate(
                endpointUrl,
                UriKind.Absolute,
                out var endpoint) ||

            endpoint.Scheme != Uri.UriSchemeHttps ||

            endpoint.Port is < 1 or > 65535 ||

            endpoint.AbsolutePath != "/" ||

            !string.IsNullOrEmpty(endpoint.UserInfo) ||

            !string.IsNullOrEmpty(endpoint.Query) ||

            !string.IsNullOrEmpty(endpoint.Fragment))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Invalid production HTTPS endpoint.");
        }

        options.Configure(
            new ConfigurationBuilder().Build(),
            reloadOnChange: false);

        Action<ListenOptions> configureListener =
            listen =>
            {
                listen.Protocols =
                    HttpProtocols.Http1AndHttp2;

                listen.UseHttps(https =>
                {
                    https.SslProtocols =
                        SslProtocols.Tls13;

                    https.ClientCertificateMode =
                        ClientCertificateMode.NoCertificate;

                    https.ServerCertificateSelector =
                        (_, _) => GetCertificate();

                    https.OnAuthenticate =
                        (_, ssl) =>
                        {
                            ssl.EnabledSslProtocols =
                                SslProtocols.Tls13;

                            ssl.AllowTlsResume = false;
                        };
                });
            };

        if (string.Equals(
                endpoint.Host,
                "localhost",
                StringComparison.OrdinalIgnoreCase))
        {
            options.ListenLocalhost(
                endpoint.Port,
                configureListener);

            return;
        }

        var host =
            endpoint.Host.Trim('[', ']');

        if (!IPAddress.TryParse(
                host,
                out var address))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Production listener must " +
                "use an IP address or localhost.");
        }

        options.Listen(
            address,
            endpoint.Port,
            configureListener);
    }

    // ==================================================
    // CERTIFICATE LIFETIME MANAGEMENT
    // ==================================================

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;

            var current =
                Interlocked.Exchange(
                    ref _active,
                    null);

            current?.Certificate.Dispose();

            foreach (var certificate
                in _retiredCertificates)
            {
                certificate.Dispose();
            }

            _retiredCertificates.Clear();
        }
    }
}