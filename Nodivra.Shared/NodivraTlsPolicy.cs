
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;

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
    // SECURE HTTP CLIENT HANDLER
    // ==================================================


    public static SocketsHttpHandler CreateApiHandler(
        bool requireTls13,
        Action<string> writeLog,
        bool disableTlsResumption = false)
    {
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,

            SslOptions =
                new SslClientAuthenticationOptions
                {
                    EnabledSslProtocols =
                        GetProtocols(requireTls13),

                    AllowTlsResume =
                        !disableTlsResumption
                },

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