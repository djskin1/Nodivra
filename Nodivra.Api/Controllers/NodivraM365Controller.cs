
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Nodivra.Api.Services;
using Nodivra.Infrastructure.Users;

namespace Nodivra.Api.Controllers;

[ApiController]
[Authorize(Policy = "m365.manage")]
[Route("api/administration/m365")]
public sealed class NodivraM365Controller : ControllerBase
{
    private readonly NodivraM365SyncService _sync;
    private readonly NodivraUserDirectoryRepository _directory;
    private readonly ILogger<NodivraM365Controller> _logger;

    public NodivraM365Controller(
        NodivraM365SyncService sync,
        NodivraUserDirectoryRepository directory,
        ILogger<NodivraM365Controller> logger)
    {
        _sync = sync;
        _directory = directory;
        _logger = logger;
    }

    // ==============================================
    // SECURITY: ADMINISTRATOR ONLY
    // ==============================================

    private async Task<bool> IsAdministratorAsync(
        CancellationToken cancellationToken)
    {
        var subject = User.FindFirst("sub")?.Value;

        if (!Guid.TryParse(subject, out var userId) ||
            userId == Guid.Empty)
        {
            return false;
        }

        return await _directory.IsAdministratorAsync(
            userId,
            cancellationToken);
    }

    // ==============================================
    // GET CONNECTION STATUS
    //
    // GET /api/administration/m365/status
    // ==============================================

    [HttpGet("status")]
    public async Task<IActionResult> Status(
        CancellationToken cancellationToken)
    {
        if (!await IsAdministratorAsync(
                cancellationToken))
        {
            return Forbid();
        }

        // Never return the client secret.
        return Ok(new
        {
            Configured = _sync.Configured
        });
    }

    // ==============================================
    // PREVIEW MICROSOFT USERS
    //
    // GET /api/administration/m365/preview
    // ==============================================

    [HttpGet("preview")]
    public async Task<IActionResult> Preview(
        CancellationToken cancellationToken)
    {
        if (!await IsAdministratorAsync(
                cancellationToken))
        {
            return Forbid();
        }

        try
        {
            var result = await _sync.PreviewAsync(
                cancellationToken);

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Microsoft 365 user preview failed.");

            return Problem(
                title: "Microsoft Graph connection failed",
                detail:
                    "The application could not retrieve users.",
                statusCode: 502);
        }
    }

    // ==============================================
    // START MANUAL USER SYNCHRONIZATION
    //
    // POST /api/administration/m365/sync
    // ==============================================

    [HttpPost("sync")]
    public async Task<IActionResult> Sync(
        CancellationToken cancellationToken)
    {
        if (!await IsAdministratorAsync(
                cancellationToken))
        {
            return Forbid();
        }

        try
        {
            var result = await _sync.SynchronizeAsync(
                User,
                HttpContext.Connection.RemoteIpAddress?
                    .ToString(),
                cancellationToken);

            return Ok(result);
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Microsoft 365 user synchronization failed.");

            return Problem(
                title: "Microsoft 365 synchronization failed",
                statusCode: 502);
        }
    }
}
