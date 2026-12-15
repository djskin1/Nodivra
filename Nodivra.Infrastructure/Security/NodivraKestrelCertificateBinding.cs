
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
    private X509Certificate2? _certificate;

    // ==================================================
    // INITIALIZE VALIDATED PRODUCTION CERTIFICATE
    // ==================================================

    public void Initialize(
        IConfiguration configuration,
        Action<string> writeLog)
    {
        if (Volatile.Read(ref _certificate) is not null)
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Certificate already initialized.");
        }

        var certificate =
            NodivraTlsCertificatePolicy
                .LoadInstalledCertificate(
                    configuration,
                    writeLog);

        if (Interlocked.CompareExchange(
                ref _certificate,
                certificate,
                null) is not null)
        {
            certificate.Dispose();

            throw new InvalidOperationException(
                "NODIVRA TLS | Duplicate certificate initialization.");
        }

        writeLog(
            "NODIVRA TLS | Kestrel certificate SHA-256: " +
            certificate.GetCertHashString(
                HashAlgorithmName.SHA256));

        writeLog(
            "NODIVRA TLS | Explicit certificate binding SUCCESS");
    }

    // ==================================================
    // RETURN ONLY THE VALIDATED CERTIFICATE
    // ==================================================

    private X509Certificate2 GetCertificate()
    {
        return Volatile.Read(ref _certificate)
            ?? throw new AuthenticationException(
                "NODIVRA TLS | No validated server certificate.");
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

        // Replace automatic configuration-based listeners.
        // Certificate selection is controlled exclusively
        // by Nodivra.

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

        // Preserve the explicitly configured bind address.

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
        Interlocked.Exchange(
            ref _certificate,
            null)?.Dispose();
    }
}
