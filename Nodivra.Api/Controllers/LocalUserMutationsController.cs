
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Nodivra.Infrastructure.Security;
using Nodivra.Infrastructure.Users;
using Nodivra.Shared.Users;

namespace Nodivra.Api.Controllers;

[ApiController]
[Authorize]
[Route("api/security/users")]
public sealed class LocalUserMutationsController : ControllerBase
{
    private readonly NodivraUserDirectoryRepository _directory;
    private readonly NodivraUserMutationRepository _mutations;
    private readonly ILogger<LocalUserMutationsController> _logger;
    private readonly NodivraAuditService _audit;

    public LocalUserMutationsController(
        NodivraUserDirectoryRepository directory,
        NodivraUserMutationRepository mutations,
        ILogger<LocalUserMutationsController> logger,
        NodivraAuditService audit)
    {
        _directory = directory;
        _mutations = mutations;
        _logger = logger;
        _audit = audit;
    }

    // ==================================================
    // CURRENT LOGGED-IN USER
    //
    // Matches the existing NODIVRA UsersController.
    // ==================================================

    private Guid? GetCurrentUserId()
    {
        var subject = User.FindFirst("sub")?.Value;

        return Guid.TryParse(subject, out var id)
            ? id
            : null;
    }

    private async Task<bool> CanManageAsync(
        Guid userId,
        CancellationToken cancellationToken)
    {
        return await _directory.IsAdministratorAsync(
            userId, cancellationToken);
    }

    // ==================================================
    // PUT /api/security/users/{id}
    //
    // Update local user's:
    // - Email
    // - FirstName
    // - LastName
    // ==================================================

    [HttpPut("{id:guid}")]
    public async Task<IActionResult> UpdateLocalUser(
        Guid id,
        [FromBody] UpdateLocalUserRequest request,
        CancellationToken cancellationToken)
    {
        var currentUserId = GetCurrentUserId();

        if (currentUserId is null)
        {
            return Forbid();
        }

        if (!await CanManageAsync(
                currentUserId.Value,
                cancellationToken))
        {
            return Forbid();
        }

        if (id == Guid.Empty)
        {
            return BadRequest(
                new { Code = "InvalidUserId" });
        }

        // DataAnnotations in UpdateLocalUserRequest
        // are automatically checked by [ApiController].

        var email = request.Email.Trim();

        if (string.IsNullOrWhiteSpace(email))
        {
            return BadRequest(
                new { Code = "EmailRequired" });
        }

        try
        {
            var result = await _mutations.UpdateLocalAsync(
                id,
                email,
                request.FirstName,
                request.LastName,
                cancellationToken);

            switch (result)
            {
                case UserMutationResult.Success:

                    _logger.LogInformation(
                        "User {UserId} updated by {ActorId}.",
                        id,
                        currentUserId.Value);

                    await _audit.WriteAsync(
                        User,
                        "Users.Updated",
                        "Success",
                        targetType: "User",
                        targetId: id.ToString(),
                        ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                        cancellationToken: cancellationToken);

                    return NoContent();

                case UserMutationResult.NotFound:

                    return NotFound(
                        new { Code = "UserNotFound" });

                case UserMutationResult.NotLocal:

                    return Conflict(
                        new { Code = "MicrosoftUserReadOnly" });

                case UserMutationResult.EmailAlreadyUsed:

                    return Conflict(
                        new { Code = "EmailAlreadyUsed" });

                default:

                    return Problem(
                        statusCode: 500);
            }
        }
        catch (SqlException ex)
            when (ex.Number is 2601 or 2627)
        {
            return Conflict(
                new { Code = "EmailAlreadyUsed" });
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Updating user {UserId} failed.",
                id);

            return Problem(
                title: "User update failed",
                statusCode: 500);
        }
    }

    // ==================================================
    // DELETE /api/security/users/{id}
    //
    // Protected:
    // - Own account
    // - Administrator accounts
    // - Microsoft 365 accounts
    // ==================================================

    [HttpDelete("{id:guid}")]
    public async Task<IActionResult> DeleteLocalUser(
        Guid id,
        CancellationToken cancellationToken)
    {
        var currentUserId = GetCurrentUserId();

        if (currentUserId is null)
        {
            return Forbid();
        }

        if (!await CanManageAsync(
                currentUserId.Value,
                cancellationToken))
        {
            return Forbid();
        }

        if (id == Guid.Empty)
        {
            return BadRequest(
                new { Code = "InvalidUserId" });
        }

        // Prevent deleting your own account.

        if (id == currentUserId.Value)
        {
            return Conflict(
                new { Code = "CannotDeleteOwnAccount" });
        }

        try
        {
            // Protect all Administrator accounts.

            var isAdministrator =
                await _directory.IsAdministratorAsync(
                    id,
                    cancellationToken);

            if (isAdministrator)
            {
                return Conflict(
                    new { Code = "AdministratorProtected" });
            }

            var result =
                await _mutations.DeleteLocalAsync(
                    id,
                    cancellationToken);

            switch (result)
            {
                case UserMutationResult.Success:

                    _logger.LogWarning(
                        "User {UserId} deleted by {ActorId}.",
                        id,
                        currentUserId.Value);


                    await _audit.WriteAsync(
                        User,
                        "Users.Updated",
                        "Success",
                        targetType: "User",
                        targetId: id.ToString(),
                        ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                        cancellationToken: cancellationToken);

                    return NoContent();

                case UserMutationResult.NotFound:

                    return NotFound(
                        new { Code = "UserNotFound" });

                case UserMutationResult.NotLocal:

                    return Conflict(
                        new { Code = "MicrosoftUserReadOnly" });

                case UserMutationResult.RoleSchemaUnavailable:

                    return Conflict(
                        new { Code = "UserRoleSchemaUnavailable" });

                default:

                    return Problem(
                        statusCode: 500);
            }
        }
        catch (SqlException ex)
            when (ex.Number == 547)
        {
            // Foreign-key dependencies still exist.
            // Transaction is rolled back.

            _logger.LogWarning(
                ex,
                "User {UserId} has database dependencies.",
                id);

            return Conflict(
                new { Code = "UserHasDependencies" });
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Deleting user {UserId} failed.",
                id);

            return Problem(
                title: "User deletion failed",
                statusCode: 500);
        }
    }
}
