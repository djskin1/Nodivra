
using System.Net;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authorization;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Api.Controllers;

[ApiController]
[Route("api/security/roles")]
[Authorize(Policy = "roles.manage")]
public sealed class NodivraRolesController : ControllerBase
{
    private readonly NodivraDbContext _database;
    private readonly IWebHostEnvironment _environment;
    private readonly NodivraAuditService _audit;

    public NodivraRolesController(
        NodivraDbContext database,
        IWebHostEnvironment environment,
        NodivraAuditService audit)
    {
        _database = database;
        _environment = environment;
        _audit = audit;
    }

    private bool IsLocalDevelopmentRequest()
    {
        if (!_environment.IsDevelopment())
            return false;

        var ip = HttpContext.Connection.RemoteIpAddress;

        if (ip?.IsIPv4MappedToIPv6 == true)
            ip = ip.MapToIPv4();

        return ip is not null && IPAddress.IsLoopback(ip);
    }

    // ==================================================
    // GET ROLES
    // ==================================================

    [HttpGet]
    public async Task<IActionResult> GetRoles(
        CancellationToken cancellationToken)
    {
        if (!IsLocalDevelopmentRequest())
            return StatusCode(403);

        var roles = await _database.Roles
            .AsNoTracking()
            .OrderByDescending(r => r.IsSystem)
            .ThenBy(r => r.Name)
            .ToListAsync(cancellationToken);

        var links = await _database.RolePermissions
            .AsNoTracking()
            .Select(link => new
            {
                link.RoleId,
                link.Permission.Code
            })
            .ToListAsync(cancellationToken);

        var allPermissions = await _database.Permissions
            .AsNoTracking()
            .Select(p => p.Code)
            .ToArrayAsync(cancellationToken);

        var result = roles.Select(role => new
        {
            role.Id,
            role.Name,
            role.IsSystem,

            Permissions = string.Equals(
                role.Name,
                NodivraRoles.Administrator,
                StringComparison.OrdinalIgnoreCase)
                    ? allPermissions
                        .OrderBy(code => code)
                        .ToArray()
                    : links
                        .Where(link => link.RoleId == role.Id)
                        .Select(link => link.Code)
                        .OrderBy(code => code)
                        .ToArray()
        });

        return Ok(result);
    }

    // ==================================================
    // GET PERMISSION CATALOG
    //
    // Returns codes only.
    // No translated display texts.
    // ==================================================

    [HttpGet("permissions")]
    public async Task<IActionResult> GetPermissions(
        CancellationToken cancellationToken)
    {
        if (!IsLocalDevelopmentRequest())
            return StatusCode(403);

        var availableCodes =
            (await _database.Permissions
                .AsNoTracking()
                .Select(p => p.Code)
                .ToListAsync(cancellationToken))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var result = new List<PermissionOption>();

        // Page permissions from the central catalog.

        foreach (var page in NodivraPermissions.Pages)
        {
            if (!availableCodes.Remove(page.Code))
                continue;

            result.Add(new PermissionOption(
                page.Code,
                page.Section,
                "Pages"));
        }

        // Action permissions, including new codes
        // that may be added to SQL Server later.

        foreach (var code in availableCodes.OrderBy(
            c => c,
            StringComparer.OrdinalIgnoreCase))
        {
            result.Add(new PermissionOption(
                code,
                SectionForAction(code),
                "Actions"));
        }

        return Ok(result);
    }

    // ==================================================
    // CREATE CUSTOM ROLE
    // ==================================================

    [HttpPost]
    public async Task<IActionResult> CreateRole(
        [FromBody] CreateRoleRequest request,
        CancellationToken cancellationToken)
    {
        if (!IsLocalDevelopmentRequest())
            return StatusCode(403);

        var name = request.Name?.Trim() ?? "";

        if (name.Length < 2 ||
            name.Length > 50 ||
            name.Any(char.IsControl))
        {
            return BadRequest(
                new ApiError("InvalidName"));
        }

        var normalizedName = name.ToUpperInvariant();

        var exists = await _database.Roles
            .AnyAsync(
                role => role.Name.ToUpper() == normalizedName,
                cancellationToken);

        if (exists)
        {
            return Conflict(
                new ApiError("DuplicateName"));
        }

        var role = new RoleRecord
        {
            Name = name,
            IsSystem = false
        };

        _database.Roles.Add(role);

        try
        {
            await _database.SaveChangesAsync(
                cancellationToken);

            await _audit.WriteAsync(
                User,
                "Roles.Created",
                "Success",
                targetType: "Role",
                targetId: role.Id.ToString(),
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
                cancellationToken: cancellationToken);
        }
        catch (DbUpdateException)
        {
            return Conflict(
                new ApiError("CreateConflict"));
        }

        return Ok(new
        {
            role.Id,
            role.Name,
            role.IsSystem,
            Permissions = Array.Empty<string>()
        });
    }

    // ==================================================
    // UPDATE ROLE PERMISSIONS
    // ==================================================

    [HttpPut("{roleId:guid}/permissions")]
    public async Task<IActionResult> UpdatePermissions(
        Guid roleId,
        [FromBody] UpdatePermissionsRequest request,
        CancellationToken cancellationToken)
    {
        if (!IsLocalDevelopmentRequest())
            return StatusCode(403);

        var role = await _database.Roles
            .FirstOrDefaultAsync(
                r => r.Id == roleId,
                cancellationToken);

        if (role is null)
            return NotFound(new ApiError("RoleNotFound"));

        if (string.Equals(
            role.Name,
            NodivraRoles.Administrator,
            StringComparison.OrdinalIgnoreCase))
        {
            return BadRequest(
                new ApiError("AdministratorProtected"));
        }

        var requestedCodes =
            (request.PermissionCodes ?? Array.Empty<string>())
            .Where(code =>
                !string.IsNullOrWhiteSpace(code))
            .Select(code => code.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (requestedCodes.Contains(
        NodivraPermissions.AgentSecurityPage,
        StringComparer.OrdinalIgnoreCase))
        {
            return BadRequest(
                new ApiError("InvalidPermission"));
        }

        var allPermissions = await _database.Permissions
            .ToListAsync(cancellationToken);

        var permissionLookup =
            allPermissions.ToDictionary(
                permission => permission.Code,
                StringComparer.OrdinalIgnoreCase);

        if (requestedCodes.Any(code =>
            !permissionLookup.ContainsKey(code)))
        {
            return BadRequest(
                new ApiError("InvalidPermission"));
        }

        var requestedIds = requestedCodes
            .Select(code => permissionLookup[code].Id)
            .ToHashSet();

        var existingLinks =
            await _database.RolePermissions
                .Where(link => link.RoleId == roleId)
                .ToListAsync(cancellationToken);

        var existingIds = existingLinks
            .Select(link => link.PermissionId)
            .ToHashSet();

        foreach (var link in existingLinks)
        {
            if (!requestedIds.Contains(link.PermissionId))
                _database.RolePermissions.Remove(link);
        }

        foreach (var permissionId in requestedIds)
        {
            if (existingIds.Contains(permissionId))
                continue;

            _database.RolePermissions.Add(
                new RolePermissionRecord
                {
                    RoleId = roleId,
                    PermissionId = permissionId
                });
        }

        await _database.SaveChangesAsync(
            cancellationToken);


        await _audit.WriteAsync(
            User,
            "Roles.PermissionsChanged",
            "Success",
            targetType: "Role",
            targetId: roleId.ToString(),
            ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString(),
            cancellationToken: cancellationToken);


        return NoContent();
    }

    // ==================================================
    // LANGUAGE-NEUTRAL GROUP IDENTIFIERS
    //
    // These identifiers are translated by UiText
    // inside the website.
    // ==================================================

    private static string SectionForAction(string code)
    {
        var prefix = code.Split('.')[0];

        return prefix switch
        {
            "dashboard" => "Dashboard",

            "devices" or "agentversions"
                or "inventory" or "eventlogs"
                => "Devices",

            "reports" => "Reports",

            "locations" or "departments" or "rooms"
                => "Locations",

            "monitoring" => "Monitoring",

            "patches" or "software"
                => "PatchSoftware",

            "remote" => "RemoteAccess",

            "automation" or "jira" or "alertrules"
                => "Automation",

            "users" or "roles" or "settings"
                or "m365" or "security"
                or "systemversions"
                => "Administration",

            _ => "Other"
        };
    }

    public sealed record CreateRoleRequest(
        string Name);

    public sealed record UpdatePermissionsRequest(
        string[]? PermissionCodes);

    public sealed record PermissionOption(
        string Code,
        string Section,
        string Kind);

    public sealed record ApiError(
        string Code);
}
