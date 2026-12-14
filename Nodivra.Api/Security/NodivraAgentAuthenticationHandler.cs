using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Nodivra.Shared;

namespace Nodivra.Api.Security;

public sealed class NodivraAgentAuthenticationHandler
    : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public const string SchemeName = "NodivraAgent";

    private readonly NodivraAgentRegistry _registry;

    public NodivraAgentAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        NodivraAgentRegistry registry)
        : base(options, logger, encoder)
    {
        _registry = registry;
    }

    // ==================================================
    // READ SINGLE HTTP HEADER
    // ==================================================

    private bool TryReadHeader(
        string name,
        out string value)
    {
        value = string.Empty;

        if (!Request.Headers.TryGetValue(
                name,
                out var values) ||
            values.Count != 1)
        {
            return false;
        }

        value = values[0] ?? string.Empty;

        return !string.IsNullOrWhiteSpace(value);
    }

    // ==================================================
    // AUTHENTICATION
    // ==================================================

    protected override async Task<AuthenticateResult>
        HandleAuthenticateAsync()
    {
        // ==============================================
        // REQUIRE HTTPS
        // ==============================================

        if (!Request.IsHttps)
        {
            return AuthenticateResult.Fail(
                "HTTPS is required.");
        }

        // ==============================================
        // VALIDATE REQUEST TARGET
        // ==============================================

        if (!HttpMethods.IsPost(Request.Method) ||
            !string.Equals(
                Request.Path.Value,
                NodivraAgentPqcProtocol.HeartbeatPath,
                StringComparison.Ordinal) ||
            Request.QueryString.HasValue)
        {
            return AuthenticateResult.Fail(
                "Invalid Agent request.");
        }

        // ==============================================
        // VALIDATE AGENT ID
        // ==============================================

        if (!TryReadHeader(
                NodivraAgentPqcProtocol.AgentIdHeader,
                out var agentIdHeader) ||
            !Guid.TryParseExact(
                agentIdHeader,
                "D",
                out var agentId) ||
            agentId == Guid.Empty)
        {
            return AuthenticateResult.Fail(
                "Invalid Agent identity.");
        }

        // ==============================================
        // REQUIRE ML-DSA-65
        // ==============================================

        if (!TryReadHeader(
                NodivraAgentPqcProtocol.AlgorithmHeader,
                out var algorithm) ||
            !string.Equals(
                algorithm,
                NodivraAgentPqcProtocol.Algorithm,
                StringComparison.Ordinal))
        {
            return AuthenticateResult.Fail(
                "ML-DSA-65 authentication is required.");
        }

        // ==============================================
        // REJECT LEGACY HEARTBEAT TOKENS
        // ==============================================

        if (Request.Headers.ContainsKey(
                "X-Nodivra-Agent-Token"))
        {
            return AuthenticateResult.Fail(
                "Legacy Agent authentication is disabled.");
        }

        // ==============================================
        // VALIDATE KEY IDENTIFIER
        // ==============================================

        if (!TryReadHeader(
                NodivraAgentPqcProtocol.KeyIdHeader,
                out var keyIdHeader) ||
            keyIdHeader.Length !=
                NodivraAgentPqcProtocol.KeyIdSize * 2)
        {
            return AuthenticateResult.Fail(
                "Invalid Agent KeyId.");
        }

        // ==============================================
        // VALIDATE TIMESTAMP
        // ==============================================

        if (!TryReadHeader(
                NodivraAgentPqcProtocol.TimestampHeader,
                out var timestampHeader) ||
            !long.TryParse(
                timestampHeader,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out var timestamp))
        {
            return AuthenticateResult.Fail(
                "Invalid Agent timestamp.");
        }

        var now =
            DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        if (!NodivraAgentPqcProtocol.IsTimestampValid(
                timestamp,
                now))
        {
            return AuthenticateResult.Fail(
                "Expired Agent timestamp.");
        }

        // ==============================================
        // VALIDATE NONCE
        // ==============================================

        if (!TryReadHeader(
                NodivraAgentPqcProtocol.NonceHeader,
                out var nonceHeader) ||
            nonceHeader.Length !=
                NodivraAgentPqcProtocol.NonceSize * 2)
        {
            return AuthenticateResult.Fail(
                "Invalid Agent nonce.");
        }

        // ==============================================
        // VALIDATE SIGNATURE HEADER
        // ==============================================

        if (!TryReadHeader(
                NodivraAgentPqcProtocol.SignatureHeader,
                out var signatureHeader) ||
            signatureHeader.Length !=
                ((NodivraAgentPqcProtocol.SignatureSize + 2)
                    / 3) * 4)
        {
            return AuthenticateResult.Fail(
                "Invalid Agent signature.");
        }

        byte[] keyId;

        byte[] nonce;

        byte[] signature;

        try
        {
            keyId =
                Convert.FromHexString(keyIdHeader);

            nonce =
                Convert.FromHexString(nonceHeader);

            signature =
                Convert.FromBase64String(signatureHeader);
        }
        catch (FormatException)
        {
            return AuthenticateResult.Fail(
                "Invalid cryptographic encoding.");
        }

        if (signature.Length !=
            NodivraAgentPqcProtocol.SignatureSize)
        {
            return AuthenticateResult.Fail(
                "Invalid signature size.");
        }

        // ==============================================
        // VALIDATE REQUEST BODY
        // ==============================================

        if (!Request.HasJsonContentType() ||
            Request.Headers.ContainsKey(
                "Content-Encoding"))
        {
            return AuthenticateResult.Fail(
                "Invalid heartbeat content.");
        }

        if (Request.ContentLength is long contentLength &&
            (contentLength <= 0 ||
             contentLength >
                NodivraAgentPqcProtocol.MaxHeartbeatBytes))
        {
            return AuthenticateResult.Fail(
                "Invalid heartbeat size.");
        }

        byte[] payloadHash;

        // Preserve the body for the existing API endpoint.

        Request.EnableBuffering(
            bufferThreshold: 64 * 1024,
            bufferLimit:
                (long)NodivraAgentPqcProtocol
                    .MaxHeartbeatBytes + 1);

        try
        {
            Request.Body.Position = 0;

            using var hash =
                IncrementalHash.CreateHash(
                    HashAlgorithmName.SHA512);

            var buffer = new byte[8192];

            long totalBytes = 0;

            while (true)
            {
                var bytesRead =
                    await Request.Body.ReadAsync(
                        buffer.AsMemory(),
                        Context.RequestAborted);

                if (bytesRead == 0)
                    break;

                totalBytes += bytesRead;

                if (totalBytes >
                    NodivraAgentPqcProtocol.MaxHeartbeatBytes)
                {
                    return AuthenticateResult.Fail(
                        "Heartbeat exceeds maximum size.");
                }

                hash.AppendData(
                    buffer,
                    0,
                    bytesRead);
            }

            if (totalBytes == 0)
            {
                return AuthenticateResult.Fail(
                    "Empty heartbeat.");
            }

            payloadHash =
                hash.GetHashAndReset();
        }
        catch (IOException)
        {
            return AuthenticateResult.Fail(
                "Unable to read heartbeat.");
        }
        finally
        {
            if (Request.Body.CanSeek)
                Request.Body.Position = 0;
        }

        // ==============================================
        // VERIFY POST-QUANTUM AUTHENTICATION
        // ==============================================

        var computerName =
            await _registry.AuthenticatePqcAsync(
                agentId,
                keyId,
                timestamp,
                nonce,
                payloadHash,
                signature,
                Context.RequestAborted);

        if (computerName is null)
        {
            Logger.LogWarning(
                "NODIVRA PQC | Agent authentication rejected | " +
                "AgentId: {AgentId}",
                agentId);

            return AuthenticateResult.Fail(
                "Invalid or disabled Agent.");
        }

        // ==============================================
        // AUTHENTICATED AGENT IDENTITY
        // ==============================================

        var identity = new ClaimsIdentity(
            [
                new Claim(
                    ClaimTypes.NameIdentifier,
                    agentId.ToString("D")),

                new Claim(
                    "nodivra.agent.computer",
                    computerName),

                new Claim(
                    "nodivra.agent.algorithm",
                    NodivraAgentPqcProtocol.Algorithm),

                new Claim(
                    "nodivra.agent.keyid",
                    Convert.ToHexString(keyId))
            ],
            SchemeName);

        Logger.LogDebug(
            "NODIVRA PQC | ML-DSA-65 HEARTBEAT VALIDATION SUCCESS | " +
            "Computer: {Computer} | KeyId: {KeyId}",
            computerName,
            Convert.ToHexString(keyId));

        return AuthenticateResult.Success(
            new AuthenticationTicket(
                new ClaimsPrincipal(identity),
                SchemeName));
    }
}
