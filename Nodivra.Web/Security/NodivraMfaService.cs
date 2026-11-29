using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Users;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Web.Security;

public sealed record NodivraMfaSetup(
    string Secret,
    string QrDataUrl);

public sealed class NodivraMfaService
{
    private const string PendingCookie =
        ".Nodivra.MfaPending";

    private readonly IServiceScopeFactory _scopes;

    private readonly IDataProtector _secretProtector;

    private readonly IDataProtector _challengeProtector;

    public NodivraMfaService(
        IServiceScopeFactory scopes,
        IDataProtectionProvider protection)
    {
        _scopes = scopes;

        _secretProtector = protection.CreateProtector(
            "Nodivra.Mfa.Secrets.v1");

        _challengeProtector = protection.CreateProtector(
            "Nodivra.Mfa.Challenges.v1");
    }

    // ==============================================
    // CURRENT USER
    // ==============================================

    private static Guid CurrentUserId(
        ClaimsPrincipal principal)
    {
        var value = principal.FindFirstValue(
            ClaimTypes.NameIdentifier);

        if (principal.Identity?.IsAuthenticated != true ||
            !Guid.TryParse(value, out var id))
        {
            throw new UnauthorizedAccessException();
        }

        return id;
    }

    // ==============================================
    // MFA ENABLED?
    // ==============================================

    public async Task<bool> IsEnabledAsync(Guid userId)
    {
        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        return await db.UserMfa
            .AsNoTracking()
            .AnyAsync(x =>
                x.UserId == userId &&
                x.EnabledUtc != null &&
                x.SecretProtected != null);
    }

    // ==============================================
    // START MFA REGISTRATION
    // ==============================================

    public async Task<NodivraMfaSetup> StartSetupAsync(
        ClaimsPrincipal principal,
        string currentPassword)
    {
        var userId = CurrentUserId(principal);

        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var profiles = scope.ServiceProvider
            .GetRequiredService<NodivraProfileRepository>();

        var profile = await profiles.GetAsync(userId);

        // Only local accounts may register local MFA.
        if (!string.Equals(
                profile?.AccountSource,
                "Local",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException();
        }

        var user = await db.Users
            .FirstOrDefaultAsync(x =>
                x.Id == userId && x.IsActive);

        if (user is null ||
            !await db.UserRoles.AnyAsync(x =>
                x.UserId == userId))
        {
            throw new UnauthorizedAccessException();
        }

        // Reverify password before changing security.
        var verified =
            new PasswordHasher<NodivraUserRecord>()
                .VerifyHashedPassword(
                    user,
                    user.PasswordHash,
                    currentPassword ?? "");

        if (verified ==
            PasswordVerificationResult.Failed)
        {
            throw new UnauthorizedAccessException();
        }

        var mfa = await db.UserMfa
            .SingleOrDefaultAsync(x =>
                x.UserId == userId);

        if (mfa?.EnabledUtc is not null)
        {
            throw new InvalidOperationException(
                "MFA is already enabled.");
        }

        // ==============================================
        // REUSE VALID PENDING MFA REGISTRATION
        // ==============================================

        var now = DateTimeOffset.UtcNow;

        if (mfa is not null &&
            mfa.PendingSecretProtected is not null &&
            mfa.PendingExpiresUtc is not null &&
            mfa.PendingExpiresUtc > now)
        {
            var existingSecret = _secretProtector.Unprotect(
                mfa.PendingSecretProtected);

            return new NodivraMfaSetup(
                existingSecret,
                NodivraTotp.GenerateQrDataUrl(
                    user.UserName,
                    existingSecret));
        }

        // ==============================================
        // START NEW MFA REGISTRATION
        // ==============================================

        var secret = NodivraTotp.GenerateSecret();

        if (mfa is null)
        {
            mfa = new UserMfaRecord
            {
                UserId = userId
            };

            db.UserMfa.Add(mfa);
        }

        mfa.PendingSecretProtected =
            _secretProtector.Protect(secret);

        mfa.PendingExpiresUtc =
            now.AddMinutes(10);

        await db.SaveChangesAsync();

        return new NodivraMfaSetup(
            secret,
            NodivraTotp.GenerateQrDataUrl(
                user.UserName,
                secret));

        // Only store the encrypted secret.
        mfa.PendingSecretProtected =
            _secretProtector.Protect(secret);

        mfa.PendingExpiresUtc =
            DateTimeOffset.UtcNow.AddMinutes(10);

        await db.SaveChangesAsync();

        return new NodivraMfaSetup(
            secret,
            NodivraTotp.GenerateQrDataUrl(
                user.UserName,
                secret));
    }

    // ==============================================
    // CONFIRM MFA REGISTRATION
    // ==============================================

    public async Task<IReadOnlyList<string>?>
        ConfirmSetupAsync(
            ClaimsPrincipal principal,
            string code)
    {
        var userId = CurrentUserId(principal);

        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var active = await db.Users.AnyAsync(x =>
            x.Id == userId && x.IsActive);

        var hasRole = await db.UserRoles.AnyAsync(x =>
            x.UserId == userId);

        if (!active || !hasRole)
        {
            throw new UnauthorizedAccessException();
        }

        var mfa = await db.UserMfa
            .SingleOrDefaultAsync(x =>
                x.UserId == userId);

        // ==============================================
        // MFA REGISTRATION DIAGNOSTICS
        // TEMPORARY - REMOVE AFTER TESTING
        // ==============================================

        var now = DateTimeOffset.UtcNow;

        var missingMfa = mfa is null;

        var alreadyEnabled =
            mfa?.EnabledUtc is not null;

        var missingSecret =
            mfa?.PendingSecretProtected is null;

        var expiresAt =
            mfa?.PendingExpiresUtc;

        var registrationExpired =
            expiresAt is null || expiresAt <= now;

        System.Diagnostics.Debug.WriteLine(
            "NODIVRA MFA DEBUG | " +
            $"MissingMfa={missingMfa} | " +
            $"AlreadyEnabled={alreadyEnabled} | " +
            $"MissingSecret={missingSecret} | " +
            $"RegistrationExpired={registrationExpired} | " +
            $"ExpiresAt={expiresAt:O} | " +
            $"ServerUtc={now:O}");

        // Important: null expiration is not valid.
        if (mfa is null ||
            mfa.EnabledUtc is not null ||
            mfa.PendingSecretProtected is null ||
            mfa.PendingExpiresUtc is null ||
            mfa.PendingExpiresUtc <=
                DateTimeOffset.UtcNow)
        {
            return null;
        }

        var secret = _secretProtector.Unprotect(
     mfa.PendingSecretProtected);
        var submittedCode = (code ?? "").Trim();

        var isValid = NodivraTotp.TryVerify(
            secret,
            submittedCode,
            out var acceptedStep);

        // Temporary diagnostics without exposing secrets.
        var totp = new OtpNet.Totp(
            OtpNet.Base32Encoding.ToBytes(secret));

        var currentCodeMatches = string.Equals(
            submittedCode,
            totp.ComputeTotp(),
            StringComparison.Ordinal);

        System.Diagnostics.Debug.WriteLine(
            "NODIVRA MFA VERIFY | " +
            $"CodeLength={submittedCode.Length} | " +
            $"CurrentCodeMatches={currentCodeMatches} | " +
            $"IsValid={isValid} | " +
            $"ServerUtc={DateTimeOffset.UtcNow:O}");

        if (!isValid)
        {
            return null;
        }

        var recoveryCodes = new List<string>();

        await using var transaction =
            await db.Database.BeginTransactionAsync();

        mfa.SecretProtected =
            mfa.PendingSecretProtected;

        mfa.PendingSecretProtected = null;
        mfa.PendingExpiresUtc = null;

        mfa.EnabledUtc = DateTimeOffset.UtcNow;
        mfa.LastAcceptedTimeStep = acceptedStep;

        // Remove any old recovery codes.
        var oldCodes = await db.MfaRecoveryCodes
            .Where(x => x.UserId == userId)
            .ToListAsync();

        db.MfaRecoveryCodes.RemoveRange(oldCodes);

        // Generate eight random recovery codes.
        for (var i = 0; i < 8; i++)
        {
            var raw = Convert.ToHexString(
                RandomNumberGenerator.GetBytes(16));

            var display = string.Join(
                "-",
                Enumerable.Range(0, 4)
                    .Select(x =>
                        raw.Substring(x * 8, 8)));

            var hash = Convert.ToHexString(
                SHA256.HashData(
                    Encoding.UTF8.GetBytes(raw)));

            db.MfaRecoveryCodes.Add(
                new UserMfaRecoveryCodeRecord
                {
                    UserId = userId,
                    CodeHash = hash
                });

            recoveryCodes.Add(display);
        }

        await db.SaveChangesAsync();

        var audit = scope.ServiceProvider
            .GetRequiredService<NodivraAuditService>();

        await audit.WriteAsync(
            principal,
            "Auth.MfaEnabled",
            "Success",
            targetType: "User",
            targetId: userId.ToString());

        await transaction.CommitAsync();

        // Plaintext recovery codes are returned once.
        return recoveryCodes;
    }

    // ==============================================
    // BEGIN LOGIN MFA CHALLENGE
    // ==============================================

    public async Task BeginLoginAsync(
        HttpContext http,
        Guid userId)
    {
        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var challenge = new UserMfaLoginChallengeRecord
        {
            UserId = userId,

            ExpiresUtc =
                DateTimeOffset.UtcNow.AddMinutes(5),

            AttemptsRemaining = 5
        };

        db.MfaLoginChallenges.Add(challenge);

        await db.SaveChangesAsync();

        // This cookie is NOT an authentication cookie.
        // It contains only a protected challenge ID.
        http.Response.Cookies.Append(
            PendingCookie,
            _challengeProtector.Protect(
                challenge.Id.ToString("N")),
            new CookieOptions
            {
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.Strict,

                Path = "/security/mfa",

                MaxAge = TimeSpan.FromMinutes(5)
            });
    }

    // ==============================================
    // COMPLETE LOGIN AFTER MFA
    // ==============================================

    public async Task<NodivraUserRecord?>
        FinishLoginAsync(
            HttpContext http,
            string code)
    {
        if (!http.Request.Cookies.TryGetValue(
                PendingCookie,
                out var protectedId))
        {
            return null;
        }

        Guid challengeId;

        try
        {
            var rawId =
                _challengeProtector.Unprotect(
                    protectedId);

            if (!Guid.TryParseExact(
                    rawId,
                    "N",
                    out challengeId))
            {
                return null;
            }
        }
        catch (CryptographicException)
        {
            return null;
        }

        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var challenge = await db.MfaLoginChallenges
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Id == challengeId);

        var now = DateTimeOffset.UtcNow;

        if (challenge is null ||
            challenge.ExpiresUtc <= now ||
            challenge.UsedUtc is not null)
        {
            return null;
        }

        // Atomically spend one login attempt.
        var attempt = await db.MfaLoginChallenges
            .Where(x =>
                x.Id == challengeId &&
                x.UsedUtc == null &&
                x.ExpiresUtc > now &&
                x.AttemptsRemaining > 0)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(
                    x => x.AttemptsRemaining,
                    x => x.AttemptsRemaining - 1));

        if (attempt != 1)
        {
            return null;
        }

        if (!await VerifyLoginCodeAsync(
                db,
                challenge.UserId,
                code))
        {
            return null;
        }

        var user = await db.Users
            .AsNoTracking()
            .FirstOrDefaultAsync(x =>
                x.Id == challenge.UserId &&
                x.IsActive);

        if (user is null ||
            !await db.UserRoles.AnyAsync(x =>
                x.UserId == user.Id))
        {
            return null;
        }

        // Challenge may only be consumed once.
        var consumed = await db.MfaLoginChallenges
            .Where(x =>
                x.Id == challengeId &&
                x.UsedUtc == null &&
                x.ExpiresUtc > DateTimeOffset.UtcNow)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(
                    x => x.UsedUtc,
                    DateTimeOffset.UtcNow));

        if (consumed != 1)
        {
            return null;
        }

        http.Response.Cookies.Delete(
            PendingCookie,
            new CookieOptions
            {
                Path = "/security/mfa"
            });

        return user;
    }

    // ==============================================
    // VERIFY TOTP OR RECOVERY CODE
    // ==============================================

    private async Task<bool> VerifyLoginCodeAsync(
        NodivraDbContext db,
        Guid userId,
        string? code)
    {
        var mfa = await db.UserMfa
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.UserId == userId);


        if (mfa?.EnabledUtc is null ||
            mfa.SecretProtected is null)
        {
            return false;
        }

        var submitted = (code ?? "").Trim();

        var secret = _secretProtector.Unprotect(
            mfa.SecretProtected);

        // ==========================================
        // NORMAL SIX-DIGIT AUTHENTICATOR CODE
        // ==========================================

        if (NodivraTotp.TryVerify(
                secret,
                submitted,
                out var step))
        {
            // Prevent accepting the same time step twice.
            var updated = await db.UserMfa
                .Where(x =>
                    x.UserId == userId &&
                    x.EnabledUtc != null &&
                    (x.LastAcceptedTimeStep == null ||
                     x.LastAcceptedTimeStep < step))
                .ExecuteUpdateAsync(setters => setters
                    .SetProperty(
                        x => x.LastAcceptedTimeStep,
                        step));

            return updated == 1;
        }

        // ==========================================
        // ONE-TIME RECOVERY CODE
        // ==========================================

        var normalized = submitted
            .Replace("-", "")
            .Replace(" ", "")
            .ToUpperInvariant();

        if (normalized.Length != 32 ||
            !normalized.All(Uri.IsHexDigit))
        {
            return false;
        }

        var hash = Convert.ToHexString(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(normalized)));

        // Atomic delete makes the code single-use.
        var deleted = await db.MfaRecoveryCodes
            .Where(x =>
                x.UserId == userId &&
                x.CodeHash == hash)
            .ExecuteDeleteAsync();

        return deleted == 1;
    }
}