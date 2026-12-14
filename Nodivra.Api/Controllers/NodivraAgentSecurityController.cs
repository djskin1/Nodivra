
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Nodivra.Api.Security;
using Nodivra.Infrastructure.Security;
using Nodivra.Shared;

namespace Nodivra.Api.Controllers;

[ApiController]

[Route("api/agents/security")]

[Authorize(
    AuthenticationSchemes =
        JwtBearerDefaults.AuthenticationScheme)]

public sealed class NodivraAgentSecurityController
    : ControllerBase
{
    private readonly NodivraAgentRegistry _registry;

    private readonly NodivraAccessService _access;

    private readonly NodivraAuditService _audit;

    public NodivraAgentSecurityController(
        NodivraAgentRegistry registry,
        NodivraAccessService access,
        NodivraAuditService audit)
    {
        _registry = registry;
        _access = access;
        _audit = audit;
    }

    private async Task<bool> IsAdministratorAsync(
        CancellationToken cancellationToken)
    {
        var access =
            await _access.GetAccessAsync(
                User,
                cancellationToken);

        return access.IsAuthenticated &&
               access.IsAdministrator;
    }

    // ==================================================
    // GET SECURITY STATUS
    // ==================================================

    [HttpGet("{computerName}")]

    public async Task<IActionResult> GetStatus(
        string computerName,
        CancellationToken cancellationToken)
    {
        if (!Request.IsHttps)
            return StatusCode(403);

        if (!await IsAdministratorAsync(
                cancellationToken))
        {
            return Forbid();
        }

        Response.Headers.CacheControl =
            "no-store";

        var state =
            await _registry.GetSecurityStateAsync(
                computerName,
                cancellationToken);

        return state is null
            ? NotFound()
            : Ok(state);
    }

    // ==================================================
    // REVOKE AGENT
    // ==================================================

    [HttpPost("{computerName}/revoke")]

    public async Task<IActionResult> Revoke(
        string computerName,
        AgentSecurityCommand request,
        CancellationToken cancellationToken)
    {
        if (!Request.IsHttps)
            return StatusCode(403);

        if (!await IsAdministratorAsync(
                cancellationToken))
        {
            return Forbid();
        }

        var revoked =
            await _registry.RevokeAsync(
                computerName,
                request.AgentId,
                User,
                HttpContext.Connection
                    .RemoteIpAddress?.ToString(),
                _audit,
                cancellationToken);

        return revoked
            ? NoContent()
            : Conflict();
    }

    // ==================================================
    // AUTHORIZE RECOVERY
    // ==================================================

    [HttpPost("{computerName}/recovery-token")]

    public async Task<IActionResult> AuthorizeRecovery(
        string computerName,
        AgentSecurityCommand request,
        CancellationToken cancellationToken)
    {
        if (!Request.IsHttps)
            return StatusCode(403);

        if (!await IsAdministratorAsync(
                cancellationToken))
        {
            return Forbid();
        }

        Response.Headers.CacheControl =
            "no-store";

        var grant =
            await _registry.IssueRecoveryTokenAsync(
                computerName,
                request.AgentId,
                User,
                HttpContext.Connection
                    .RemoteIpAddress?.ToString(),
                _audit,
                cancellationToken);

        return grant is null
            ? Conflict()
            : Ok(grant);
    }
}