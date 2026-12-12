
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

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

    protected override async Task<AuthenticateResult>
        HandleAuthenticateAsync()
    {
        if (!Request.IsHttps)
        {
            return AuthenticateResult.Fail(
                "HTTPS is required.");
        }

        if (!Request.Headers.TryGetValue(
                "X-Nodivra-Agent-Id", out var idHeader) ||
            idHeader.Count != 1 ||
            !Guid.TryParse(idHeader.ToString(), out var agentId))
        {
            return AuthenticateResult.Fail(
                "Invalid agent identity.");
        }

        if (!Request.Headers.TryGetValue(
                "X-Nodivra-Agent-Token", out var tokenHeader) ||
            tokenHeader.Count != 1)
        {
            return AuthenticateResult.Fail(
                "Agent authentication token missing.");
        }

        var computerName =
            await _registry.AuthenticateAsync(
                agentId,
                tokenHeader.ToString(),
                Context.RequestAborted);

        if (computerName is null)
        {
            Logger.LogWarning(
                "NODIVRA authentication rejected for Agent {AgentId}",
                agentId);

            return AuthenticateResult.Fail(
                "Invalid or disabled agent.");
        }

        var identity = new ClaimsIdentity(
            [
                new Claim(
                    ClaimTypes.NameIdentifier,
                    agentId.ToString()),

                new Claim(
                    "nodivra.agent.computer",
                    computerName)
            ],
            SchemeName);

        return AuthenticateResult.Success(
            new AuthenticationTicket(
                new ClaimsPrincipal(identity),
                SchemeName));
    }
}
