using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;

using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

using Nodivra.Infrastructure.Data;

namespace Nodivra.Api.Security;

public sealed class NodivraAgentAuthenticationHandler
    : AuthenticationHandler<AuthenticationSchemeOptions>
{
    public const string SchemeName = "NodivraAgent";

    private readonly NodivraDbContext _database;

    public NodivraAgentAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        NodivraDbContext database)
        : base(options, logger, encoder)
    {
        _database = database;
    }

    protected override async Task<AuthenticateResult>
        HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(
                "X-Nodivra-Agent-Token",
                out var values))
        {
            return AuthenticateResult.NoResult();
        }

        if (values.Count != 1)
        {
            return AuthenticateResult.Fail(
                "Invalid agent authentication.");
        }

        var token = values.ToString().Trim();

        if (token.Length != 64 ||
            !token.All(Uri.IsHexDigit))
        {
            return AuthenticateResult.Fail(
                "Invalid agent authentication.");
        }

        // Zowel hoofdletters als kleine letters accepteren.
        var normalizedToken = token.ToUpperInvariant();

        var tokenHash = Convert.ToHexString(
            SHA256.HashData(
                Encoding.ASCII.GetBytes(normalizedToken)));

        // De database bepaalt of de agent nog actief is.
        var agent = await _database.AgentCredentials
            .AsNoTracking()
            .Where(x =>
                x.TokenHash == tokenHash &&
                x.RevokedUtc == null)
            .Select(x => new { x.Id })
            .SingleOrDefaultAsync(
                Context.RequestAborted);

        if (agent is null)
        {
            return AuthenticateResult.Fail(
                "Invalid agent authentication.");
        }

        // Deze claims behoren bij de agent.
        // Niet bij een ingelogde Nodivra-gebruiker.
        var claims = new[]
        {
            new Claim(
                "agent_id",
                agent.Id.ToString("D")),

            new Claim(
                ClaimTypes.NameIdentifier,
                agent.Id.ToString("D"))
        };

        var identity = new ClaimsIdentity(
            claims,
            SchemeName);

        var principal = new ClaimsPrincipal(identity);

        var ticket = new AuthenticationTicket(
            principal,
            SchemeName);

        return AuthenticateResult.Success(ticket);
    }
}