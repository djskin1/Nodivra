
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
    // INITIALIZE PRODUCTION CERTIFICATE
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
                configuration["Tls:CertificateDnsName"]
                    ?.Trim();

            if (string.IsNullOrWhiteSpace(dnsName))
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate DNS name missing.");
            }

            _certificateDnsName = dnsName;

            RefreshAuthorizedCertificates(
                configuration,
                configuration,
                writeLog);

            writeLog(
                "NODIVRA TLS | Explicit certificate binding SUCCESS");
        }
    }

    // ==================================================
    // VALIDATE CERTIFICATE AUTHORIZATION
    // ==================================================

    private static string RequireFingerprint(
        string? value)
    {
        var fingerprint = value?.Trim();

        if (fingerprint is not { Length: 64 } ||
            !fingerprint.All(Uri.IsHexDigit))
        {
            throw new CryptographicException(
                "NODIVRA TLS | Invalid authorized " +
                "certificate fingerprint.");
        }

        return fingerprint.ToUpperInvariant();
    }

    // ==================================================
    // BLOCK ACTIVE CERTIFICATE
    // ==================================================

    internal void BlockActiveCertificate()
    {
        lock (_sync)
        {
            if (_active is not null)
            {
                Volatile.Write(
                    ref _active,
                    _active with
                    {
                        IsTrusted = false
                    });
            }
        }
    }

    // ==================================================
    // REFRESH AUTHORIZED CERTIFICATES
    // ==================================================

    internal void RefreshAuthorizedCertificates(
        IConfiguration configuration,
        IConfiguration authorization,
        Action<string> writeLog)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(
                _disposed, this);

            try
            {
                var dnsName =
                    authorization["Tls:CertificateDnsName"]
                        ?.Trim();

                if (string.IsNullOrWhiteSpace(
                        _certificateDnsName) ||

                    !string.Equals(
                        dnsName,
                        _certificateDnsName,
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        "NODIVRA TLS | Certificate DNS " +
                        "authorization mismatch.");
                }

                var committed =
                    RequireFingerprint(
                        authorization[
                            "Tls:CertificateSha256"]);

                var pendingValue =
                    authorization[
                        "Tls:PendingCertificateSha256"];

                if (pendingValue is null)
                {
                    throw new InvalidOperationException(
                        "NODIVRA TLS | Pending certificate " +
                        "authorization missing.");
                }

                var pending =
                    string.IsNullOrWhiteSpace(pendingValue)
                        ? null
                        : RequireFingerprint(pendingValue);

                if (pending == committed)
                {
                    throw new InvalidOperationException(
                        "NODIVRA TLS | Duplicate certificate " +
                        "authorization.");
                }

                // Block a certificate which is no longer
                // explicitly authorized.

                if (_active is not null)
                {
                    var currentFingerprint =
                        _active.Certificate.GetCertHashString(
                            HashAlgorithmName.SHA256);

                    if (currentFingerprint != committed &&
                        currentFingerprint != pending)
                    {
                        BlockActiveCertificate();
                    }
                }

                // Prefer the authorized replacement.

                if (pending is not null)
                {
                    if (TrySelectCertificate(
                            configuration,
                            pending,
                            writeLog))
                    {
                        return;
                    }

                    writeLog(
                        "NODIVRA TLS | Pending certificate " +
                        "rejected. Validating committed certificate.");
                }

                // Recover only to the explicitly authorized
                // committed certificate.

                if (TrySelectCertificate(
                        configuration,
                        committed,
                        writeLog))
                {
                    return;
                }

                throw new CryptographicException(
                    "NODIVRA TLS | No authorized trusted " +
                    "server certificate available.");
            }
            catch
            {
                BlockActiveCertificate();

                throw;
            }
        }
    }

    // ==================================================
    // VALIDATE AND SELECT AUTHORIZED CERTIFICATE
    // ==================================================

    private bool TrySelectCertificate(
        IConfiguration configuration,
        string fingerprint,
        Action<string> writeLog)
    {
        var current = _active;

        var currentFingerprint =
            current?.Certificate.GetCertHashString(
                HashAlgorithmName.SHA256);

        var selectingCurrent =
            current is not null &&
            string.Equals(
                currentFingerprint,
                fingerprint,
                StringComparison.OrdinalIgnoreCase);

        X509Certificate2? replacement = null;

        try
        {
            if (selectingCurrent)
            {
                // Validate the actual active certificate
                // and private key again.

                NodivraTlsCertificatePolicy
                    .ValidateCertificate(
                        current!.Certificate,
                        _certificateDnsName!,
                        writeLog);

                Volatile.Write(
                    ref _active,
                    new CertificateState(
                        current.Certificate,
                        Stopwatch.GetTimestamp(),
                        true));

                if (!current.IsTrusted)
                {
                    writeLog(
                        "NODIVRA TLS | CERTIFICATE TRUST RESTORED");
                }

                return true;
            }

            if (current is not null &&
                _retiredCertificates.Count >=
                MaxRetiredCertificates)
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Certificate retention limit " +
                    "reached. Controlled restart required.");
            }

            replacement =
                NodivraTlsCertificatePolicy
                    .LoadInstalledCertificate(
                        configuration,
                        writeLog,
                        fingerprint);

            var replacementState =
                new CertificateState(
                    replacement,
                    Stopwatch.GetTimestamp(),
                    true);

            // Retain the previous certificate because a TLS
            // handshake may still reference its object.

            if (current is not null)
            {
                _retiredCertificates.Add(
                    current.Certificate);
            }

            Volatile.Write(
                ref _active,
                replacementState);

            // Ownership is now transferred to active state.

            replacement = null;
        }
        catch (Exception ex)
        {
            if (selectingCurrent)
            {
                BlockActiveCertificate();
            }

            writeLog(
                $"NODIVRA TLS | Certificate {fingerprint} " +
                $"validation rejected: {ex.Message}");

            return false;
        }
        finally
        {
            replacement?.Dispose();
        }

        writeLog(
            "NODIVRA TLS | Active certificate SHA-256: " +
            fingerprint);

        writeLog(
            "NODIVRA TLS | CERTIFICATE ACTIVATION SUCCESS");

        return true;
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
