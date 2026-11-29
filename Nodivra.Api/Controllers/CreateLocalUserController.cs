using System.ComponentModel.DataAnnotations;
using System.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;
using Nodivra.Infrastructure.Users;
using Nodivra.Shared.Users;


namespace Nodivra.Api.Controllers;

[ApiController]
[Authorize(Policy = "users.manage")]
[Route("api/security/users/create")]
public sealed class CreateLocalUserController : ControllerBase
{
    private readonly NodivraDbContext _database;
    private readonly NodivraUserDirectoryRepository _directory;
    private readonly ILogger<CreateLocalUserController> _logger;
    private readonly NodivraAuditService _audit;

    public CreateLocalUserController(
        NodivraDbContext database,
        NodivraUserDirectoryRepository directory,
        ILogger<CreateLocalUserController> logger,
        NodivraAuditService audit)
    {
        _database = database;
        _directory = directory;
        _logger = logger;
        _audit = audit;
    }

    // ==================================================
    // AUTHORIZATION
    // ==================================================

    private async Task<bool> CanCreateAsync(
        CancellationToken cancellationToken)
    {
        var subject = User.FindFirst("sub")?.Value;

        if (!Guid.TryParse(subject, out var userId) ||
            userId == Guid.Empty)
        {
            return false;
        }

        // Consistent met het bestaande gebruikersbeheer:
        // alleen Administrator mag accounts beheren.

        return await _directory.IsAdministratorAsync(
            userId,
            cancellationToken);
    }

    // ==================================================
    // GET AVAILABLE ROLES
    // ==================================================

    [HttpGet("roles")]
    public async Task<IActionResult> GetRoles(
        CancellationToken cancellationToken)
    {
        if (!await CanCreateAsync(cancellationToken))
            return Forbid();

        var roles = await _database.Roles
            .AsNoTracking()
            .OrderBy(x => x.Name)
            .Select(x => new CreateLocalUserRoleDto
            {
                Id = x.Id,
                Name = x.Name
            })
            .ToListAsync(cancellationToken);

        return Ok(roles);
    }

    // ==================================================
    // CREATE LOCAL USER
    // ==================================================

    [HttpPost]
    public async Task<IActionResult> Create(
        [FromBody] CreateLocalUserRequest request,
        CancellationToken cancellationToken)
    {
        if (!await CanCreateAsync(cancellationToken))
            return Forbid();

        var userName = request.UserName?.Trim() ?? "";
        var email = request.Email?.Trim() ?? "";

        var firstName =
            string.IsNullOrWhiteSpace(request.FirstName)
                ? null
                : request.FirstName.Trim();

        var lastName =
            string.IsNullOrWhiteSpace(request.LastName)
                ? null
                : request.LastName.Trim();

        if (userName.Length is < 3 or > 100 ||
            userName.Any(char.IsControl))
        {
            return BadRequest(
                new { Code = "InvalidUserName" });
        }

        if (email.Length is < 3 or > 254 ||
            !new EmailAddressAttribute().IsValid(email))
        {
            return BadRequest(
                new { Code = "InvalidEmail" });
        }

        if (firstName?.Length > 100 ||
            lastName?.Length > 100)
        {
            return BadRequest(
                new { Code = "InvalidName" });
        }

        if (request.Password is null ||
            request.Password.Length is < 16 or > 128)
        {
            return BadRequest(
                new { Code = "InvalidPassword" });
        }

        if (request.RoleId == Guid.Empty)
        {
            return BadRequest(
                new { Code = "InvalidRole" });
        }

        var normalizedUserName =
            userName.ToUpperInvariant();

        try
        {
            await using var transaction =
                await _database.Database.BeginTransactionAsync(
                    IsolationLevel.Serializable,
                    cancellationToken);

            // ==========================================
            // VALIDATE ROLE
            // ==========================================

            var roleExists = await _database.Roles
                .AsNoTracking()
                .AnyAsync(
                    x => x.Id == request.RoleId,
                    cancellationToken);

            if (!roleExists)
            {
                return BadRequest(
                    new { Code = "InvalidRole" });
            }

            // ==========================================
            // DUPLICATE USERNAME
            // ==========================================

            var usernameExists = await _database.Users
                .AsNoTracking()
                .AnyAsync(
                    x => x.NormalizedUserName ==
                         normalizedUserName,
                    cancellationToken);

            if (usernameExists)
            {
                return Conflict(
                    new { Code = "UserNameAlreadyUsed" });
            }

            // ==========================================
            // DUPLICATE EMAIL
            // ==========================================

            var connection =
                _database.Database.GetDbConnection();

            await using (var command =
                connection.CreateCommand())
            {
                command.Transaction =
                    transaction.GetDbTransaction();

                command.CommandText = """
                    SELECT TOP (1) [Id]
                    FROM [dbo].[Users] WITH (UPDLOCK, HOLDLOCK)
                    WHERE [Email] IS NOT NULL
                      AND LOWER(LTRIM(RTRIM([Email])))
                          = LOWER(@email);
                    """;

                var parameter = command.CreateParameter();

                parameter.ParameterName = "@email";
                parameter.Value = email;

                command.Parameters.Add(parameter);

                var existing = await command.ExecuteScalarAsync(
                    cancellationToken);

                if (existing is not null &&
                    existing != DBNull.Value)
                {
                    return Conflict(
                        new { Code = "EmailAlreadyUsed" });
                }
            }

            // ==========================================
            // CREATE USER
            // ==========================================

            var user = new NodivraUserRecord
            {
                Id = Guid.NewGuid(),
                UserName = userName,
                NormalizedUserName = normalizedUserName,
                IsActive = true
            };

            var hasher =
                new PasswordHasher<NodivraUserRecord>();

            user.PasswordHash = hasher.HashPassword(
                user,
                request.Password);

            _database.Users.Add(user);

            // ==========================================
            // ASSIGN ROLE
            // ==========================================

            _database.UserRoles.Add(
                new NodivraUserRoleRecord
                {
                    UserId = user.Id,
                    RoleId = request.RoleId
                });

            await _database.SaveChangesAsync(
                cancellationToken);

            // The existing Users entity maps only the
            // authentication columns. Contact fields
            // are maintained through parameterized SQL,
            // consistent with the current repository.

            var affected = await _database.Database
                .ExecuteSqlInterpolatedAsync(
                    $"""
                    UPDATE [dbo].[Users]
                    SET
                        [Email] = {email},
                        [FirstName] = {firstName},
                        [LastName] = {lastName}
                    WHERE [Id] = {user.Id};
                    """,
                    cancellationToken);

            if (affected != 1)
            {
                throw new InvalidOperationException(
                    "Local user contact update failed.");
            }

            await _audit.WriteAsync(
                User,
                "Users.Created",
                "Success",
                targetType: "User",
                targetId: user.Id.ToString(),
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                cancellationToken: cancellationToken);

            await transaction.CommitAsync(
                cancellationToken);

            _logger.LogInformation(
                "Local user {UserId} created.",
                user.Id);

            return Ok(new CreateLocalUserResultDto
            {
                Id = user.Id,
                UserName = user.UserName
            });
        }
        catch (DbUpdateException ex)
            when (ex.InnerException is SqlException sql &&
                  sql.Number is 2601 or 2627)
        {
            return Conflict(
                new { Code = "CreateConflict" });
        }
        catch (SqlException ex)
            when (ex.Number is 2601 or 2627)
        {
            return Conflict(
                new { Code = "CreateConflict" });
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Creating local user failed.");

            return Problem(
                title: "Local user creation failed",
                statusCode: 500);
        }
    }
}
