using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Encodings.Web;

using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace Nodivra.Api.Security;

public sealed class NodivraAgentAuthenticationHandler
    : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public const string SchemeName = "NodivraAgent";

    private readonly IConfiguration _configuration;

    public NodivraAgentAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IConfiguration configuration)
        : base(options, logger, encoder)
    {
        _configuration = configuration;
    }

    protected override Task<AuthenticateResult>
        HandleAuthenticateAsync()
    {
        // De server moet een geldige API-sleutel hebben.
        var secret = _configuration["Security:AgentApiKey"];

        if (!TryKeyBytes(secret, out var expected))
        {
            return Task.FromResult(
                AuthenticateResult.Fail(
                    "Agent API key not configured."));
        }

        // De agent moet dezelfde sleutel meesturen.
        if (!Request.Headers.TryGetValue(
            "X-Nodivra-Agent-Token",
            out var header))
        {
            CryptographicOperations.ZeroMemory(expected);

            return Task.FromResult(
                AuthenticateResult.NoResult());
        }

        if (header.Count != 1 ||
            !TryKeyBytes(header.ToString(), out var supplied))
        {
            CryptographicOperations.ZeroMemory(expected);

            return Task.FromResult(
                AuthenticateResult.Fail(
                    "Invalid agent API key."));
        }

        bool valid;

        try
        {
            // Vergelijk zonder tijdsafhankelijke
            // vergelijking van sleutelbytes.
            valid = CryptographicOperations.FixedTimeEquals(
                expected,
                supplied);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expected);
            CryptographicOperations.ZeroMemory(supplied);
        }

        if (!valid)
        {
            return Task.FromResult(
                AuthenticateResult.Fail(
                    "Invalid agent API key."));
        }

        // Agent-authenticatie is gescheiden
        // van gebruikersauthenticatie.
        var identity = new ClaimsIdentity(
            [
                new Claim(
                    ClaimTypes.NameIdentifier,
                    "Nodivra.AgentFleet")
            ],
            SchemeName);

        var principal = new ClaimsPrincipal(identity);

        var ticket = new AuthenticationTicket(
            principal,
            SchemeName);

        return Task.FromResult(
            AuthenticateResult.Success(ticket));
    }

    private static bool TryKeyBytes(
        string? value,
        out byte[] bytes)
    {
        bytes = [];

        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > 128)
        {
            return false;
        }

        try
        {
            var candidate = Convert.FromBase64String(value);

            if (candidate.Length != 32)
            {
                CryptographicOperations.ZeroMemory(candidate);
                return false;
            }

            bytes = candidate;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}