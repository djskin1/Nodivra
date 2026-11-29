
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Nodivra.Api.Services;
using Nodivra.Infrastructure.Security;
using Nodivra.Infrastructure.Users;

namespace Nodivra.Api.Controllers;

[ApiController]
[Authorize(Policy = "m365.manage")]
[Route("api/administration/m365")]
public sealed class NodivraM365Controller : ControllerBase
{
    private readonly NodivraM365SettingsService _settings;
    private readonly NodivraM365DirectoryService _directoryService;
    private readonly NodivraUserDirectoryRepository _users;
    private readonly NodivraAuditService _audit;
    private readonly ILogger<NodivraM365Controller> _logger;

    public NodivraM365Controller(
        NodivraM365SettingsService settings,
        NodivraM365DirectoryService directoryService,
        NodivraUserDirectoryRepository users,
        NodivraAuditService audit,
        ILogger<NodivraM365Controller> logger)
    {
        _settings = settings;
        _directoryService = directoryService;
        _users = users;
        _audit = audit;
        _logger = logger;
    }

    // Administrator-only, checked server-side.
    private async Task<bool> IsAdministratorAsync(
        CancellationToken ct)
    {
        var subject = User.FindFirst("sub")?.Value;

        if (!Guid.TryParse(subject, out var userId) ||
            userId == Guid.Empty)
        {
            return false;
        }

        return await _users.IsAdministratorAsync(
            userId, ct);
    }

    [HttpGet("settings")]
    public async Task<IActionResult> GetSettings(
        CancellationToken ct)
    {
        if (!await IsAdministratorAsync(ct))
            return Forbid();

        return Ok(await _settings.GetAsync(ct));
    }

    [HttpPut("settings")]
    public async Task<IActionResult> SaveSettings(
        [FromBody] M365SaveSettingsRequest request,
        CancellationToken ct)
    {
        if (!await IsAdministratorAsync(ct))
            return Forbid();

        try
        {
            var saved = await _settings.SaveAsync(
                request, ct);

            await _audit.WriteAsync(
                User,
                "M365.SettingsChanged",
                "Success",
                targetType: "Microsoft365",
                ipAddress:
                    HttpContext.Connection.RemoteIpAddress?
                        .ToString(),
                cancellationToken: ct);

            return Ok(saved);
        }
        catch (ArgumentException)
        {
            return BadRequest(new
            {
                Code = "InvalidM365Settings"
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Saving M365 configuration failed.");

            return Problem(statusCode: 500);
        }
    }

    [HttpDelete("settings")]
    public async Task<IActionResult> DeleteSettings(
        CancellationToken ct)
    {
        if (!await IsAdministratorAsync(ct))
            return Forbid();

        try
        {
            await _settings.DeleteAsync(ct);

            await _audit.WriteAsync(
                User,
                "M365.SettingsRemoved",
                "Success",
                targetType: "Microsoft365",
                ipAddress:
                    HttpContext.Connection.RemoteIpAddress?
                        .ToString(),
                cancellationToken: ct);

            return NoContent();
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Removing M365 configuration failed.");

            return Problem(statusCode: 500);
        }
    }

    [HttpGet("preview")]
    public async Task<IActionResult> Preview(
        CancellationToken ct)
    {
        if (!await IsAdministratorAsync(ct))
            return Forbid();

        try
        {
            return Ok(
                await _directoryService.PreviewAsync(ct));
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(
                ex,
                "M365 connection or directory is unavailable.");

            return Conflict(new
            {
                Code = "M365Unavailable"
            });
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Microsoft Graph connection failed.");

            return Problem(
                title: "Microsoft Graph unavailable",
                statusCode: 502);
        }
    }

    [HttpPost("sync")]
    public async Task<IActionResult> Synchronize(
        CancellationToken ct)
    {
        if (!await IsAdministratorAsync(ct))
            return Forbid();

        try
        {
            var result =
                await _directoryService.SynchronizeAsync(
                    User,
                    HttpContext.Connection.RemoteIpAddress?
                        .ToString(),
                    ct);

            return Ok(result);
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogWarning(
                ex,
                "M365 synchronization rejected.");

            return Conflict(new
            {
                Code = "M365Unavailable"
            });
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "M365 synchronization failed.");

            return Problem(statusCode: 502);
        }
    }
}