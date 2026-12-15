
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

    private X509Certificate2? _certificate;

    private readonly List<X509Certificate2>
        _retiredCertificates = new();

    private bool _disposed;

    private const int MaxRetiredCertificates = 16;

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

            if (_certificate is not null)
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate already initialized.");
            }

            var certificate =
                NodivraTlsCertificatePolicy
                    .LoadInstalledCertificate(
                        configuration,
                        writeLog);

            Volatile.Write(
                ref _certificate,
                certificate);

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

            var certificate = _certificate
                ?? throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate not initialized.");

            return
            (
                certificate.GetCertHashString(
                    HashAlgorithmName.SHA256),

                certificate.NotAfter.ToUniversalTime()
            );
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

            var current = _certificate
                ?? throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate not initialized.");

            var currentFingerprint =
                current.GetCertHashString(
                    HashAlgorithmName.SHA256);

            if (string.Equals(
                    currentFingerprint,
                    approvedFingerprint,
                    StringComparison.OrdinalIgnoreCase))
            {
                // The approved certificate is already active.

                return false;
            }

            if (_retiredCertificates.Count >=
                MaxRetiredCertificates)
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate retention limit " +
                    "reached. Controlled service restart required.");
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
                // Prevent replacement with an older or
                // shorter-lived certificate.

                if (replacement.NotAfter.ToUniversalTime() <=
                    current.NotAfter.ToUniversalTime())
                {
                    throw new CryptographicException(
                        "NODIVRA TLS | Replacement certificate " +
                        "must have a later expiration date.");
                }

                // Retain the previous certificate object.
                // Existing TLS handshakes may still reference it.

                _retiredCertificates.Add(current);

                // Publish the replacement for new connections.

                Volatile.Write(
                    ref _certificate,
                    replacement);

                activated = true;

                writeLog(
                    $"NODIVRA TLS | Previous SHA-256: " +
                    $"{currentFingerprint}");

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
    // RETURN ONLY THE VALIDATED CERTIFICATE
    // ==================================================

    private X509Certificate2 GetCertificate()
    {
        var certificate =
            Volatile.Read(ref _certificate)

            ?? throw new AuthenticationException(
                "NODIVRA TLS | No validated server certificate.");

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

            Interlocked.Exchange(
                ref _certificate,
                null)?.Dispose();

            foreach (var certificate
                in _retiredCertificates)
            {
                certificate.Dispose();
            }

            _retiredCertificates.Clear();
        }
    }
}