using System.Security.Claims;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Users;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Web.Security;

public static class NodivraPasskeyEndpoints
{
    private const string RegistrationOptionsKey =
        "Nodivra.Passkeys.RegistrationOptions";

    private const string RegistrationUserKey =
        "Nodivra.Passkeys.RegistrationUser";

    private const string RegistrationNameKey =
        "Nodivra.Passkeys.RegistrationName";

    private const string LoginOptionsKey =
        "Nodivra.Passkeys.LoginOptions";

    private const string LoginUserKey =
        "Nodivra.Passkeys.LoginUser";

    private const string ChallengeExpiryKey =
        "Nodivra.Passkeys.ExpiresUtc";

    public static IEndpointRouteBuilder MapNodivraPasskeys(
        this IEndpointRouteBuilder endpoints)
    {
        // ==============================================
        // REGISTER: BEGIN
        // ==============================================

        endpoints.MapPost(
            "/security/passkeys/register/begin",
            async (
                RegisterBeginRequest request,
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraDbContext db,
                NodivraProfileRepository profiles,
                IFido2 fido2,
                CancellationToken ct) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                if (!TryCurrentUser(http.User, out var userId))
                    return Results.Unauthorized();

                var user = await ActiveLocalUserAsync(
                    db, profiles, userId, ct);

                if (user is null)
                    return Results.Forbid();

                var verified =
                    new PasswordHasher<NodivraUserRecord>()
                        .VerifyHashedPassword(
                            user,
                            user.PasswordHash,
                            request.CurrentPassword ?? "");

                if (verified == PasswordVerificationResult.Failed)
                    return Results.BadRequest(
                        "Huidig wachtwoord is onjuist.");

                var name = request.Name?.Trim();

                if (string.IsNullOrWhiteSpace(name) ||
                    name.Length > 100)
                {
                    return Results.BadRequest(
                        "Geef een naam van maximaal 100 tekens op.");
                }

                var existing = await db.UserPasskeys
                    .AsNoTracking()
                    .Where(x => x.UserId == userId)
                    .Select(x => x.CredentialId)
                    .ToListAsync(ct);

                var options = fido2.RequestNewCredential(
                    new RequestNewCredentialParams
                    {
                        User = new Fido2User
                        {
                            Id = user.Id.ToByteArray(),
                            Name = user.UserName,
                            DisplayName = user.UserName
                        },

                        ExcludeCredentials = existing
                            .Select(id =>
                                new PublicKeyCredentialDescriptor(id))
                            .ToList(),

                        AuthenticatorSelection =
                            new AuthenticatorSelection
                            {
                                ResidentKey =
                                    ResidentKeyRequirement.Required,

                                UserVerification =
                                    UserVerificationRequirement.Required
                            },

                        AttestationPreference =
                            AttestationConveyancePreference.None
                    });

                ClearRegistration(http.Session);

                http.Session.SetString(
                    RegistrationOptionsKey,
                    options.ToJson());

                http.Session.SetString(
                    RegistrationUserKey,
                    user.Id.ToString());

                http.Session.SetString(
                    RegistrationNameKey,
                    name);

                SetExpiry(http.Session);

                return Results.Json(options);
            })
            .RequireAuthorization()
            .RequireRateLimiting("nodivra-login");

        // ==============================================
        // REGISTER: FINISH
        // ==============================================

        endpoints.MapPost(
            "/security/passkeys/register/finish",
            async (
                AuthenticatorAttestationRawResponse response,
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraDbContext db,
                NodivraProfileRepository profiles,
                NodivraAuditService audit,
                IFido2 fido2,
                CancellationToken ct) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                if (!TryCurrentUser(http.User, out var userId))
                    return Results.Unauthorized();

                var json = http.Session.GetString(
                    RegistrationOptionsKey);

                var pendingUser = http.Session.GetString(
                    RegistrationUserKey);

                var name = http.Session.GetString(
                    RegistrationNameKey);

                var valid = ChallengeIsValid(http.Session);

                ClearRegistration(http.Session);

                if (!valid ||
                    json is null ||
                    name is null ||
                    pendingUser != userId.ToString())
                {
                    return Results.BadRequest(
                        "Registratie is verlopen.");
                }

                var user = await ActiveLocalUserAsync(
                    db, profiles, userId, ct);

                if (user is null)
                    return Results.Forbid();

                try
                {
                    var options =
                        CredentialCreateOptions.FromJson(json);

                    var credential =
                        await fido2.MakeNewCredentialAsync(
                            new MakeNewCredentialParams
                            {
                                AttestationResponse = response,
                                OriginalOptions = options,

                                IsCredentialIdUniqueToUserCallback =
                                    async (args, token) =>
                                        !await db.UserPasskeys
                                            .AnyAsync(
                                                x => x.CredentialId
                                                    .SequenceEqual(
                                                        args.CredentialId),
                                                token)
                            },
                            ct);

                    db.UserPasskeys.Add(
                        new NodivraPasskeyRecord
                        {
                            UserId = userId,
                            CredentialId = credential.Id,
                            PublicKey = credential.PublicKey,
                            UserHandle =
                                user.Id.ToByteArray(),

                            SignCount =
                                credential.SignCount,

                            Name = name,
                            CreatedUtc = DateTimeOffset.UtcNow,

                            IsBackupEligible =
                                credential.IsBackupEligible,

                            IsBackedUp =
                                credential.IsBackedUp
                        });

                    await db.SaveChangesAsync(ct);

                    await audit.WriteAsync(
                        http.User,
                        "Auth.PasskeyRegistered",
                        "Success",
                        targetType: "User",
                        targetId: userId.ToString(),
                        ipAddress: http.Connection.RemoteIpAddress?.ToString(),
                        cancellationToken: ct);

                    return Results.Ok(
                        new { Success = true });
                }
                catch (Fido2VerificationException)
                {
                    return Results.BadRequest(
                        "Passkeyregistratie mislukt.");
                }
                catch (DbUpdateException)
                {
                    return Results.Conflict(
                        "Deze passkey is al geregistreerd.");
                }
            })
            .RequireAuthorization()
            .RequireRateLimiting("nodivra-login");

        // ==============================================
        // LOGIN: BEGIN
        // ==============================================

        endpoints.MapPost(
            "/security/passkeys/login/begin",
            async (
                LoginBeginRequest request,
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraDbContext db,
                NodivraProfileRepository profiles,
                IFido2 fido2,
                CancellationToken ct) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                ClearLogin(http.Session);

                var username = request.UserName?.Trim();

                if (string.IsNullOrWhiteSpace(username) ||
                    username.Length > 100)
                {
                    return Results.BadRequest(
                        "Aanmelden met passkey is niet mogelijk.");
                }

                var normalized =
                    username.ToUpperInvariant();

                var user = await db.Users
                    .AsNoTracking()
                    .FirstOrDefaultAsync(
                        x => x.NormalizedUserName == normalized &&
                             x.IsActive,
                        ct);

                if (user is null ||
                    await ActiveLocalUserAsync(
                        db, profiles, user.Id, ct) is null)
                {
                    return Results.BadRequest(
                        "Aanmelden met passkey is niet mogelijk.");
                }

                var credentialIds = await db.UserPasskeys
                    .AsNoTracking()
                    .Where(x => x.UserId == user.Id)
                    .Select(x => x.CredentialId)
                    .ToListAsync(ct);

                if (credentialIds.Count == 0)
                {
                    return Results.BadRequest(
                        "Aanmelden met passkey is niet mogelijk.");
                }

                var options = fido2.GetAssertionOptions(
                    new GetAssertionOptionsParams
                    {
                        AllowedCredentials = credentialIds
                            .Select(id =>
                                new PublicKeyCredentialDescriptor(id))
                            .ToList(),

                        UserVerification =
                            UserVerificationRequirement.Required
                    });

                http.Session.SetString(
                    LoginOptionsKey,
                    options.ToJson());

                http.Session.SetString(
                    LoginUserKey,
                    user.Id.ToString());

                SetExpiry(http.Session);

                return Results.Json(options);
            })
            .AllowAnonymous()
            .RequireRateLimiting("nodivra-login");

        // ==============================================
        // LOGIN: FINISH
        // ==============================================

        endpoints.MapPost(
            "/security/passkeys/login/finish",
            async (
                AuthenticatorAssertionRawResponse response,
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraDbContext db,
                NodivraProfileRepository profiles,
                IFido2 fido2,
                NodivraAuditService audit,
                CancellationToken ct) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                var json =
                    http.Session.GetString(LoginOptionsKey);

                var pendingUser =
                    http.Session.GetString(LoginUserKey);

                var valid = ChallengeIsValid(http.Session);

                ClearLogin(http.Session);

                if (!valid ||
                    json is null ||
                    !Guid.TryParse(pendingUser, out var userId))
                {
                    return Results.Unauthorized();
                }

                var user = await ActiveLocalUserAsync(
                    db, profiles, userId, ct);

                if (user is null)
                    return Results.Unauthorized();

                var credential = await db.UserPasskeys
                    .FirstOrDefaultAsync(
                        x => x.UserId == userId &&
                             x.CredentialId.SequenceEqual(
                                 response.RawId),
                        ct);

                if (credential is null ||
                    credential.SignCount < 0 ||
                    credential.SignCount > uint.MaxValue)
                {
                    return Results.Unauthorized();
                }

                try
                {
                    var options =
                        AssertionOptions.FromJson(json);

                    var result = await fido2.MakeAssertionAsync(
                        new MakeAssertionParams
                        {
                            AssertionResponse = response,
                            OriginalOptions = options,

                            StoredPublicKey =
                                credential.PublicKey,

                            StoredSignatureCounter =
                                (uint)credential.SignCount,

                            IsUserHandleOwnerOfCredentialIdCallback =
                                (args, token) =>
                                    Task.FromResult(
                                        args.UserHandle.SequenceEqual(
                                            credential.UserHandle) &&
                                        args.CredentialId.SequenceEqual(
                                            credential.CredentialId))
                        },
                        ct);

                    credential.SignCount = result.SignCount;
                    credential.LastUsedUtc = DateTimeOffset.UtcNow;

                    await db.SaveChangesAsync(ct);

                    // Successful passkey authentication.
                    // Existing Nodivra cookie settings remain.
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
                        new ClaimsIdentity(
                            claims,
                            NodivraAuthEndpoints.Scheme));

                    await http.SignInAsync(
                        NodivraAuthEndpoints.Scheme,
                        principal,
                        new AuthenticationProperties
                        {
                            IsPersistent = false,
                            ExpiresUtc =
                                DateTimeOffset.UtcNow.AddHours(8)
                        });

                    await audit.WriteAsync(
                        principal,
                        "Auth.PasskeyLoginSuccess",
                        "Success",
                        targetType: "User",
                        targetId: user.Id.ToString(),
                        ipAddress: http.Connection.RemoteIpAddress?.ToString(),
                        cancellationToken: ct);

                    return Results.Ok(
                        new { Success = true });
                }
                catch (Fido2VerificationException)
                {
                    return Results.Unauthorized();
                }
            })
            .AllowAnonymous()
            .RequireRateLimiting("nodivra-login");

        // ==============================================
        // LIST REGISTERED PASSKEYS
        // ==============================================

        endpoints.MapGet(
            "/security/passkeys",
            async (
                HttpContext http,
                NodivraDbContext db,
                CancellationToken ct) =>
            {
                if (!TryCurrentUser(http.User, out var userId))
                    return Results.Unauthorized();

                var keys = await db.UserPasskeys
                    .AsNoTracking()
                    .Where(x => x.UserId == userId)
                    .OrderByDescending(x => x.CreatedUtc)
                    .Select(x => new
                    {
                        x.Id,
                        x.Name,
                        x.CreatedUtc,
                        x.LastUsedUtc
                    })
                    .ToListAsync(ct);

                return Results.Ok(keys);
            })
            .RequireAuthorization();

        // ==============================================
        // REMOVE PASSKEY
        // ==============================================

        endpoints.MapPost(
            "/security/passkeys/remove",
            async (
                RemoveRequest request,
                HttpContext http,
                IAntiforgery antiforgery,
                NodivraDbContext db,
                NodivraProfileRepository profiles,
                NodivraAuditService audit,
                CancellationToken ct) =>
            {
                await antiforgery.ValidateRequestAsync(http);

                if (!TryCurrentUser(http.User, out var userId))
                    return Results.Unauthorized();

                var user = await ActiveLocalUserAsync(
                    db, profiles, userId, ct);

                if (user is null)
                    return Results.Forbid();

                var verified =
                    new PasswordHasher<NodivraUserRecord>()
                        .VerifyHashedPassword(
                            user,
                            user.PasswordHash,
                            request.CurrentPassword ?? "");

                if (verified == PasswordVerificationResult.Failed)
                {
                    return Results.BadRequest(
                        "Huidig wachtwoord is onjuist.");
                }

                var record = await db.UserPasskeys
                    .FirstOrDefaultAsync(
                        x => x.Id == request.Id &&
                             x.UserId == userId,
                        ct);

                if (record is null)
                    return Results.NotFound();

                db.UserPasskeys.Remove(record);
                await db.SaveChangesAsync(ct);

                await audit.WriteAsync(
                    http.User,
                    "Auth.PasskeyRemoved",
                    "Success",
                    targetType: "User",
                    targetId: userId.ToString(),
                    ipAddress: http.Connection.RemoteIpAddress?.ToString(),
                    cancellationToken: ct);

                return Results.Ok(
                    new { Success = true });
            })
            .RequireAuthorization()
            .RequireRateLimiting("nodivra-login");

        return endpoints;
    }

    // ==============================================
    // ACCOUNT VALIDATION
    // ==============================================

    private static async Task<NodivraUserRecord?>
        ActiveLocalUserAsync(
            NodivraDbContext db,
            NodivraProfileRepository profiles,
            Guid userId,
            CancellationToken ct)
    {
        var user = await db.Users
            .FirstOrDefaultAsync(
                x => x.Id == userId && x.IsActive,
                ct);

        if (user is null)
            return null;

        var hasRole = await db.UserRoles
            .AnyAsync(x => x.UserId == userId, ct);

        if (!hasRole)
            return null;

        var profile = await profiles.GetAsync(userId, ct);

        if (!string.Equals(
                profile?.AccountSource,
                "Local",
                StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return user;
    }

    private static bool TryCurrentUser(
        ClaimsPrincipal principal,
        out Guid userId)
    {
        userId = Guid.Empty;

        return principal.Identity?.IsAuthenticated == true &&
               Guid.TryParse(
                   principal.FindFirstValue(
                       ClaimTypes.NameIdentifier),
                   out userId) &&
               userId != Guid.Empty;
    }

    // ==============================================
    // CHALLENGE LIFETIME
    // ==============================================

    private static void SetExpiry(ISession session)
    {
        session.SetString(
            ChallengeExpiryKey,
            DateTimeOffset.UtcNow
                .AddMinutes(5)
                .ToUnixTimeSeconds()
                .ToString());
    }

    private static bool ChallengeIsValid(ISession session)
    {
        return long.TryParse(
                   session.GetString(ChallengeExpiryKey),
                   out var expiry) &&
               DateTimeOffset.UtcNow.ToUnixTimeSeconds() <= expiry;
    }

    private static void ClearRegistration(ISession session)
    {
        session.Remove(RegistrationOptionsKey);
        session.Remove(RegistrationUserKey);
        session.Remove(RegistrationNameKey);
        session.Remove(ChallengeExpiryKey);
    }

    private static void ClearLogin(ISession session)
    {
        session.Remove(LoginOptionsKey);
        session.Remove(LoginUserKey);
        session.Remove(ChallengeExpiryKey);
    }

    // ==============================================
    // REQUEST MODELS
    // ==============================================

    private sealed record RegisterBeginRequest(
        string? CurrentPassword,
        string? Name);

    private sealed record LoginBeginRequest(
        string? UserName);

    private sealed record RemoveRequest(
        Guid Id,
        string? CurrentPassword);
}
