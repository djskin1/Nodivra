
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Nodivra.Infrastructure.Users;
using Nodivra.Shared.Users;

namespace Nodivra.Api.Controllers;

[ApiController]
[Authorize]
[Route("api/profile")]
public sealed class MyProfileController : ControllerBase
{
    private readonly NodivraProfileRepository _profiles;
    private readonly NodivraUserMutationRepository _mutations;
    private readonly ILogger<MyProfileController> _logger;

    public MyProfileController(
        NodivraProfileRepository profiles,
        NodivraUserMutationRepository mutations,
        ILogger<MyProfileController> logger)
    {
        _profiles = profiles;
        _mutations = mutations;
        _logger = logger;
    }

    // ==================================================
    // CURRENT AUTHENTICATED USER
    // ==================================================

    private Guid? CurrentUserId()
    {
        if (User.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        foreach (var claim in User.Claims)
        {
            if (claim.Type != "sub" &&
                claim.Type !=
                    System.Security.Claims.ClaimTypes.NameIdentifier)
            {
                continue;
            }

            if (Guid.TryParse(claim.Value, out var userId) &&
                userId != Guid.Empty)
            {
                return userId;
            }
        }

        return null;
    }

    // ==================================================
    // MAP INFRASTRUCTURE DATA TO SHARED DTO
    //
    // This mapping belongs in the API layer.
    // ==================================================

    private static MyProfileDto ToDto(
        NodivraProfileRecord record)
    {
        return new MyProfileDto
        {
            Id = record.Id,

            UserName = record.UserName,

            Role = record.Role,

            Source = record.AccountSource,

            Email = record.Email,

            FirstName = record.FirstName,

            LastName = record.LastName,

            PreferredLanguage = record.PreferredLanguage,

            DisplayNameMode = record.DisplayNameMode
        };
    }

    // ==================================================
    // GET /api/profile
    // ==================================================

    [HttpGet]
    public async Task<ActionResult<MyProfileDto>> Get(
        CancellationToken cancellationToken)
    {
        var userId = CurrentUserId();

        if (userId is null)
        {
            return Unauthorized();
        }

        var record = await _profiles.GetAsync(
            userId.Value,
            cancellationToken);

        if (record is null)
        {
            return NotFound();
        }

        return Ok(ToDto(record));
    }

    // ==================================================
    // PUT /api/profile
    //
    // Update own local contact details.
    // Username, role and source are not editable.
    // ==================================================

    [HttpPut]
    public async Task<IActionResult> Update(
        [FromBody] UpdateLocalUserRequest request,
        CancellationToken cancellationToken)
    {
        var userId = CurrentUserId();

        if (userId is null)
        {
            return Unauthorized();
        }

        var record = await _profiles.GetAsync(
            userId.Value,
            cancellationToken);

        if (record is null)
        {
            return NotFound();
        }

        if (!string.Equals(
                record.AccountSource,
                UserSources.Local,
                StringComparison.OrdinalIgnoreCase))
        {
            return Conflict(
                new
                {
                    Code = "MicrosoftUserReadOnly"
                });
        }

        try
        {
            var result =
                await _mutations.UpdateLocalAsync(
                    userId.Value,
                    request.Email.Trim(),
                    request.FirstName,
                    request.LastName,
                    cancellationToken);

            return result switch
            {
                UserMutationResult.Success =>
                    NoContent(),

                UserMutationResult.NotFound =>
                    NotFound(),

                UserMutationResult.NotLocal =>
                    Conflict(
                        new
                        {
                            Code = "MicrosoftUserReadOnly"
                        }),

                UserMutationResult.EmailAlreadyUsed =>
                    Conflict(
                        new
                        {
                            Code = "EmailAlreadyUsed"
                        }),

                _ => Problem(statusCode: 500)
            };
        }
        catch (SqlException ex)
            when (ex.Number is 2601 or 2627)
        {
            return Conflict(
                new
                {
                    Code = "EmailAlreadyUsed"
                });
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Updating own profile failed for {UserId}.",
                userId.Value);

            return Problem(
                title: "Profile update failed",
                statusCode: 500);
        }
    }

    // ==================================================
    // PUT /api/profile/language
    //
    // Save the language of the logged-in account.
    // ==================================================

    [HttpPut("language")]
    public async Task<IActionResult> UpdateLanguage(
        [FromBody] UpdateMyLanguageRequest request,
        CancellationToken cancellationToken)
    {
        var userId = CurrentUserId();

        if (userId is null)
        {
            return Unauthorized();
        }

        try
        {
            var saved =
                await _profiles.SetPreferredLanguageAsync(
                    userId.Value,
                    request.Language,
                    cancellationToken);

            if (!saved)
            {
                return NotFound();
            }

            return NoContent();
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Updating language failed for {UserId}.",
                userId.Value);

            return Problem(
                title: "Language update failed",
                statusCode: 500);
        }
    }

    [HttpPut("display-name")]
    public async Task<IActionResult> UpdateDisplayNameMode(
    [FromBody] UpdateDisplayNameModeRequest request,
    CancellationToken cancellationToken)
    {
        var userId = CurrentUserId();

        if (userId is null)
            return Unauthorized();

        if (request.Mode is not ("UserName" or "FullName"))
            return BadRequest();

        var saved = await _profiles.SetDisplayNameModeAsync(
            userId.Value,
            request.Mode,
            cancellationToken);

        return saved ? NoContent() : NotFound();
    }
}
