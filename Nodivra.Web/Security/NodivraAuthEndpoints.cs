
using System.Security.Claims;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.RateLimiting;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;

namespace Nodivra.Web.Security;

public static class NodivraAuthEndpoints
{
    public const string Scheme = "NodivraCookie";

    public static IEndpointRouteBuilder MapNodivraAuth(
        this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost(
            "/security/login",
            async (
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraDbContext database,
                NodivraMfaService mfa) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                if (!http.Request.HasFormContentType)
                    return Results.BadRequest();

                var form = await http.Request.ReadFormAsync();

                var userName =
                    form["UserName"].ToString().Trim();

                var password =
                    form["Password"].ToString();

                if (string.IsNullOrWhiteSpace(userName) ||
                    string.IsNullOrWhiteSpace(password))
                {
                    return Results.LocalRedirect(
                        "/login?invalid=1");
                }

                var normalized =
                    userName.ToUpperInvariant();

                var user = await database.Users
                    .FirstOrDefaultAsync(u =>
                        u.NormalizedUserName == normalized &&
                        u.IsActive);

                if (user is null)
                {
                    return Results.LocalRedirect(
                        "/login?invalid=1");
                }

                var hasher =
                    new PasswordHasher<NodivraUserRecord>();

                var verification =
                    hasher.VerifyHashedPassword(
                        user,
                        user.PasswordHash,
                        password);

                if (verification ==
                    PasswordVerificationResult.Failed)
                {
                    return Results.LocalRedirect(
                        "/login?invalid=1");
                }

                var hasRole = await database.UserRoles
                    .AnyAsync(link =>
                        link.UserId == user.Id);

                if (!hasRole)
                {
                    return Results.LocalRedirect(
                        "/login?invalid=1");
                }

                if (verification ==
                    PasswordVerificationResult.SuccessRehashNeeded)
                {
                    user.PasswordHash = hasher.HashPassword(
                        user,
                        password);

                    await database.SaveChangesAsync();
                }

                // ==============================================
                // MFA REQUIRED?
                // ==============================================

                if (await mfa.IsEnabledAsync(user.Id))
                {
                    // Password was correct.
                    // Do NOT issue the normal login cookie yet.

                    await mfa.BeginLoginAsync(
                        http,
                        user.Id);

                    return Results.LocalRedirect(
                        "/login?mfa=1");
                }

                var claims = new[]
                {
                    new Claim(
                        ClaimTypes.NameIdentifier,
                        user.Id.ToString()),

                    new Claim(
                        ClaimTypes.Name,
                        user.UserName)
                };

                var principal = new ClaimsPrincipal(
                    new ClaimsIdentity(claims, Scheme));

                await http.SignInAsync(
                    Scheme,
                    principal,
                    new AuthenticationProperties
                    {
                        IsPersistent = false,
                        ExpiresUtc =
                            DateTimeOffset.UtcNow.AddHours(8)
                    });

                return Results.LocalRedirect("/");
            })
            .AllowAnonymous()
            .RequireRateLimiting("nodivra-login");

        endpoints.MapPost(
            "/security/logout",
            async (
                HttpContext http,
                IAntiforgery antiforgery) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                await http.SignOutAsync(Scheme);

                return Results.LocalRedirect("/login");
            })
            .RequireAuthorization();

        // ==============================================
        // VERIFY MFA DURING LOGIN
        // ==============================================

        endpoints.MapPost(
            "/security/mfa/verify",
            async (
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraMfaService mfa) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                if (!http.Request.HasFormContentType)
                {
                    return Results.BadRequest();
                }

                var form = await http.Request.ReadFormAsync();

                var code = form["Code"]
                    .ToString()
                    .Trim();

                var user = await mfa.FinishLoginAsync(
                    http,
                    code);

                if (user is null)
                {
                    return Results.LocalRedirect(
                        "/login?mfa=invalid");
                }

                // ======================================
                // MFA SUCCESSFUL
                // NORMAL AUTH COOKIE MAY NOW BE ISSUED
                // ======================================

                var claims = new[]
                {
            new Claim(
                ClaimTypes.NameIdentifier,
                user.Id.ToString()),

            new Claim(
                ClaimTypes.Name,
                user.UserName)
                };

                var principal = new ClaimsPrincipal(
                    new ClaimsIdentity(claims, Scheme));

                await http.SignInAsync(
                    Scheme,
                    principal,
                    new AuthenticationProperties
                    {
                        IsPersistent = false,

                        ExpiresUtc =
                            DateTimeOffset.UtcNow.AddHours(8)
                    });

                return Results.LocalRedirect("/");
            })
            .AllowAnonymous()
            .RequireRateLimiting("nodivra-login");

        return endpoints;
    }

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

        var userName =
            configuration["Security:BootstrapUserName"]?.Trim();

        var password =
            configuration["Security:BootstrapPassword"];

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
            .SingleOrDefaultAsync(r =>
                r.Name == "Administrator");

        if (administratorRole is null)
        {
            logger.LogWarning(
                "NODIVRA Administrator role is missing.");
            return;
        }

        var user = new NodivraUserRecord
        {
            UserName = userName,
            NormalizedUserName =
                userName.ToUpperInvariant(),
            IsActive = true
        };

        var hasher =
            new PasswordHasher<NodivraUserRecord>();

        user.PasswordHash = hasher.HashPassword(
            user,
            password);

        database.Users.Add(user);

        database.UserRoles.Add(
            new NodivraUserRoleRecord
            {
                UserId = user.Id,
                RoleId = administratorRole.Id
            });

        await database.SaveChangesAsync();

        logger.LogInformation(
            "Initial NODIVRA Administrator account created.");
    }
}
