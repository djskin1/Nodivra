
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Nodivra.Infrastructure.Users;
using Nodivra.Shared.Users;

namespace Nodivra.Api.Controllers;

[ApiController]
[Authorize]
[Route("api/security/users")]
public sealed class UsersController : ControllerBase
{
    private readonly NodivraUserDirectoryRepository _repository;
    private readonly ILogger<UsersController> _logger;

    public UsersController(
        NodivraUserDirectoryRepository repository,
        ILogger<UsersController> logger)
    {
        _repository = repository;
        _logger = logger;
    }

    // ==================================================
    // GET /api/security/users
    //
    // Alleen-lezen overzicht.
    // Geen password hashes of MFA-secrets.
    // ==================================================

    [HttpGet]
    public async Task<ActionResult<
        IReadOnlyList<UserDirectoryItemDto>>> GetUsers(
            CancellationToken cancellationToken)
    {
        // NODIVRA JWT gebruikt de GUID in de "sub"-claim.

        var subject = User.FindFirst("sub")?.Value;

        if (!Guid.TryParse(subject, out var currentUserId))
        {
            return Forbid();
        }

        // Beveiliging op de API, niet alleen in Razor.
        // Voor deze eerste fase: Administrator-only.

        if (!await _repository.IsAdministratorAsync(
                currentUserId,
                cancellationToken))
        {
            return Forbid();
        }

        try
        {
            var records =
                await _repository.GetUsersAsync(
                    cancellationToken);

            var users = records
                .Select(record => new UserDirectoryItemDto
                {
                    Id = record.Id,
                    UserName = record.UserName,
                    Email = record.Email,
                    FirstName = record.FirstName,
                    LastName = record.LastName,
                    Role = record.Role,
                    Source = record.Source
                })
                .ToArray();

            return Ok(users);
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Unable to load NODIVRA user directory.");

            return Problem(
                title: "User directory unavailable",
                statusCode: StatusCodes.Status500InternalServerError);
        }
    }
}
