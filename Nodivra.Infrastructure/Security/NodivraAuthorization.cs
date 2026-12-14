
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Nodivra.Infrastructure.Data;

namespace Nodivra.Infrastructure.Security;

public sealed class NodivraGrantedAccess
{
    public bool IsAuthenticated { get; }

    public bool IsAdministrator { get; }

    private readonly HashSet<string> _permissions;

    public NodivraGrantedAccess(
        bool isAuthenticated,
        bool isAdministrator,
        IEnumerable<string> permissions)
    {
        IsAuthenticated = isAuthenticated;
        IsAdministrator = isAdministrator;

        _permissions = new HashSet<string>(
            permissions,
            StringComparer.OrdinalIgnoreCase);
    }

    public bool Allows(string permission)
    {
        if (!IsAuthenticated)
            return false;

        // Agent security is reserved for Administrators.

        if (string.Equals(
                permission,
                NodivraPermissions.AgentSecurityPage,
                StringComparison.OrdinalIgnoreCase))
        {
            return IsAdministrator;
        }

        return IsAdministrator ||
               _permissions.Contains(permission);
    }

    public bool AllowsAll(
        IEnumerable<string> permissions)
    {
        return IsAuthenticated &&
               permissions.All(Allows);
    }

    public static NodivraGrantedAccess Denied() =>
        new(false, false, []);
}

public sealed class NodivraAccessService
{
    private readonly IServiceScopeFactory _scopeFactory;

    public NodivraAccessService(
        IServiceScopeFactory scopeFactory)
    {
        _scopeFactory = scopeFactory;
    }

    public async Task<NodivraGrantedAccess> GetAccessAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken = default)
    {
        if (principal.Identity?.IsAuthenticated != true)
            return NodivraGrantedAccess.Denied();

        var userIdValue =
            principal.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? principal.FindFirstValue("sub");

        if (!Guid.TryParse(userIdValue, out var userId))
            return NodivraGrantedAccess.Denied();

        using var scope = _scopeFactory.CreateScope();

        var database = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var active = await database.Users
            .AsNoTracking()
            .AnyAsync(
                u => u.Id == userId && u.IsActive,
                cancellationToken);

        if (!active)
            return NodivraGrantedAccess.Denied();

        var roleIds = await database.UserRoles
            .AsNoTracking()
            .Where(link => link.UserId == userId)
            .Select(link => link.RoleId)
            .ToArrayAsync(cancellationToken);

        if (roleIds.Length == 0)
            return NodivraGrantedAccess.Denied();

        var administrator = await database.Roles
            .AsNoTracking()
            .AnyAsync(
                role => roleIds.Contains(role.Id) &&
                        role.Name == "Administrator",
                cancellationToken);

        if (administrator)
        {
            return new NodivraGrantedAccess(
                true,
                true,
                []);
        }

        var permissions = await database.RolePermissions
            .AsNoTracking()
            .Where(link => roleIds.Contains(link.RoleId))
            .Select(link => link.Permission.Code)
            .Distinct()
            .ToArrayAsync(cancellationToken);

        return new NodivraGrantedAccess(
            true,
            false,
            permissions);
    }
}

public sealed class NodivraPermissionRequirement
    : IAuthorizationRequirement
{
    public string Code { get; }

    public NodivraPermissionRequirement(string code)
    {
        Code = code;
    }
}

public sealed class NodivraPermissionHandler
    : AuthorizationHandler<NodivraPermissionRequirement>
{
    private readonly NodivraAccessService _access;

    public NodivraPermissionHandler(
        NodivraAccessService access)
    {
        _access = access;
    }

    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        NodivraPermissionRequirement requirement)
    {
        var access = await _access.GetAccessAsync(
            context.User);

        if (access.Allows(requirement.Code))
        {
            context.Succeed(requirement);
        }
    }
}

public static class NodivraAuthorizationRegistration
{
    public static IServiceCollection AddNodivraPermissions(
        this IServiceCollection services)
    {
        services.AddScoped<NodivraAccessService>();

        services.AddScoped<
            IAuthorizationHandler,
            NodivraPermissionHandler>();

        services.AddAuthorization(options =>
        {
            foreach (var code in NodivraPermissions.All.Distinct())
            {
                options.AddPolicy(
                    code,
                    policy =>
                    {
                        policy.RequireAuthenticatedUser();
                        policy.AddRequirements(
                            new NodivraPermissionRequirement(code));
                    });
            }
        });

        return services;
    }
}
