using System.Security.Claims;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Web.Security;

public static class NodivraAuthEndpoints
{
    public const string Scheme = "NodivraCookie";

    public static IEndpointRouteBuilder MapNodivraAuth(
        this IEndpointRouteBuilder endpoints)
    {
        // ======================================================
        // PASSWORD LOGIN
        // ======================================================
        endpoints.MapPost(
            "/security/login",
            async (
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraDbContext database,
                NodivraMfaService mfa,
                NodivraAuditService audit) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                if (!http.Request.HasFormContentType)
                    return Results.BadRequest();

                var form = await http.Request.ReadFormAsync();

                var userName = form["UserName"].ToString().Trim();
                var password = form["Password"].ToString();
                var ipAddress = http.Connection.RemoteIpAddress?.ToString();

                // Never store a submitted username or password in the audit log.
                // An unauthenticated attempt has no verified actor.
                if (string.IsNullOrWhiteSpace(userName) ||
                    string.IsNullOrWhiteSpace(password))
                {
                    await audit.WriteAsync(
                        null,
                        "Auth.LoginFailed",
                        "Failed",
                        ipAddress: ipAddress,
                        cancellationToken: http.RequestAborted);

                    return Results.LocalRedirect("/login?invalid=1");
                }

                var normalized = userName.ToUpperInvariant();

                var user = await database.Users
<<<<<<< HEAD
                    .FirstOrDefaultAsync(u =>
                        u.NormalizedUserName == normalized &&
                        u.IsActive);
=======
                    .FirstOrDefaultAsync(
                        u => u.NormalizedUserName == normalized &&
                             u.IsActive,
                        http.RequestAborted);
>>>>>>> parent of 144f62f (m365 nog niet werkend)

                if (user is null)
                {
                    await audit.WriteAsync(
                        null,
                        "Auth.LoginFailed",
                        "Failed",
                        ipAddress: ipAddress,
                        cancellationToken: http.RequestAborted);

                    return Results.LocalRedirect("/login?invalid=1");
                }

                var hasher = new PasswordHasher<NodivraUserRecord>();
                var verification = hasher.VerifyHashedPassword(
                    user,
                    user.PasswordHash,
                    password);

                if (verification == PasswordVerificationResult.Failed)
                {
                    await audit.WriteAsync(
                        null,
                        "Auth.LoginFailed",
                        "Failed",
                        ipAddress: ipAddress,
                        cancellationToken: http.RequestAborted);

                    return Results.LocalRedirect("/login?invalid=1");
                }

                var hasRole = await database.UserRoles
                        .AnyAsync(
                            link => link.UserId == user.Id,
                            http.RequestAborted);

                if (!hasRole)
                {
                    await audit.WriteAsync(
                        null,
                        "Auth.LoginFailed",
                        "Failed",
                        ipAddress: ipAddress,
                        cancellationToken: http.RequestAborted);

                    return Results.LocalRedirect("/login?invalid=1");
                }

                if (verification == PasswordVerificationResult.SuccessRehashNeeded)
                {
                    user.PasswordHash = hasher.HashPassword(user, password);
                    await database.SaveChangesAsync(http.RequestAborted);
                }

                // MFA users must finish their challenge before receiving
                // an authenticated cookie or a successful login audit event.
                if (await mfa.IsEnabledAsync(user.Id))
                {
                    await mfa.BeginLoginAsync(http, user.Id);
                    return Results.LocalRedirect("/login?mfa=1");
                }

                var claims = new[]
                {
                    new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                    new Claim(ClaimTypes.Name, user.UserName)
                };

                var principal = new ClaimsPrincipal(
                    new ClaimsIdentity(claims, Scheme));

                // Store the verified login before issuing the cookie.
                await audit.WriteAsync(
                    principal,
                    "Auth.LoginSuccess",
                    "Success",
                    targetType: "User",
                    targetId: user.Id.ToString(),
                    ipAddress: ipAddress,
                    cancellationToken: http.RequestAborted);

                await http.SignInAsync(
                    Scheme,
                    principal,
                    new AuthenticationProperties
                    {
                        IsPersistent = false,
                        ExpiresUtc = DateTimeOffset.UtcNow.AddHours(8)
                    });

                return Results.LocalRedirect("/");
            })
            .AllowAnonymous()
            .RequireRateLimiting("nodivra-login");

        // ======================================================
        // LOGOUT
        // ======================================================
        endpoints.MapPost(
            "/security/logout",
            async (
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraAuditService audit) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                await audit.WriteAsync(
                    http.User,
                    "Auth.Logout",
                    "Success",
                    ipAddress: http.Connection.RemoteIpAddress?.ToString(),
                    cancellationToken: http.RequestAborted);

                await http.SignOutAsync(Scheme);

                return Results.LocalRedirect("/login");
            })
            .RequireAuthorization();

        // ======================================================
        // MFA LOGIN VERIFICATION
        // ======================================================
        endpoints.MapPost(
            "/security/mfa/verify",
            async (
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraMfaService mfa,
                NodivraAuditService audit) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                if (!http.Request.HasFormContentType)
                    return Results.BadRequest();

                var form = await http.Request.ReadFormAsync();
                var code = form["Code"].ToString().Trim();
                var ipAddress = http.Connection.RemoteIpAddress?.ToString();

                var user = await mfa.FinishLoginAsync(http, code);

                if (user is null)
                {
                    await audit.WriteAsync(
                        null,
                        "Auth.MfaLoginFailed",
                        "Failed",
                        ipAddress: ipAddress,
                        cancellationToken: http.RequestAborted);

                    return Results.LocalRedirect("/login?mfa=invalid");
                }

                var claims = new[]
                {
                    new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                    new Claim(ClaimTypes.Name, user.UserName)
                };

                var principal = new ClaimsPrincipal(
                    new ClaimsIdentity(claims, Scheme));

                await audit.WriteAsync(
                    principal,
                    "Auth.MfaLoginSuccess",
                    "Success",
                    targetType: "User",
                    targetId: user.Id.ToString(),
                    ipAddress: ipAddress,
                    cancellationToken: http.RequestAborted);

                await http.SignInAsync(
                    Scheme,
                    principal,
                    new AuthenticationProperties
                    {
                        IsPersistent = false,
                        ExpiresUtc = DateTimeOffset.UtcNow.AddHours(8)
                    });

                return Results.LocalRedirect("/");
            })
            .AllowAnonymous()
            .RequireRateLimiting("nodivra-login");

        return endpoints;
    }

    // ======================================================
    // EXISTING INITIAL ADMINISTRATOR BOOTSTRAP
    // ======================================================
    public static async Task BootstrapAdministratorAsync(
        IServiceProvider services,
        IConfiguration configuration,
        ILogger logger)
    {
        using var scope = services.CreateScope();

        var database = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var connection = database.Database.GetDbConnection();

        var existingUsers = await database.Users.CountAsync();

        logger.LogWarning(
            "NODIVRA BOOTSTRAP | Server={Server} | Database={Database} | Users={Count}",
            connection.DataSource,
            connection.Database,
            existingUsers);

        if (existingUsers > 0)
            return;

        var userName = configuration["Security:BootstrapUserName"]?.Trim();
        var password = configuration["Security:BootstrapPassword"];

        if (string.IsNullOrWhiteSpace(userName) ||
            string.IsNullOrWhiteSpace(password) ||
            userName.Length > 100 ||
            password.Length < 16)
        {
            throw new InvalidOperationException(
                "NODIVRA Administrator bootstrap: gebruikersnaam ontbreekt " +
                "of wachtwoord heeft minder dan 16 tekens.");
        }

        var administratorRole = await database.Roles
            .SingleOrDefaultAsync(r => r.Name == "Administrator");

        if (administratorRole is null)
        {
            logger.LogWarning(
                "NODIVRA Administrator role is missing.");
            return;
        }

        var user = new NodivraUserRecord
        {
            UserName = userName,
            NormalizedUserName = userName.ToUpperInvariant(),
            IsActive = true
        };

        var hasher = new PasswordHasher<NodivraUserRecord>();
        user.PasswordHash = hasher.HashPassword(user, password);

        database.Users.Add(user);

        database.UserRoles.Add(
            new NodivraUserRoleRecord
            {
                UserId = user.Id,
                RoleId = administratorRole.Id
            });
    }
}



