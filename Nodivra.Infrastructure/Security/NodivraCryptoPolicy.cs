namespace Nodivra.Infrastructure.Security;

public static class NodivraCryptoPolicy
{
    // ==================================================
    // JWT AUTHENTICATION
    // ==================================================

    public const string JwtIssuer = "Nodivra.Web";

    public const string JwtAudience = "Nodivra.Api";

    public static TimeSpan JwtLifetime =>
        TimeSpan.FromMinutes(2);

    public static TimeSpan JwtClockSkew =>
        TimeSpan.FromSeconds(15);

    // ==================================================
    // POST-QUANTUM CRYPTOGRAPHY
    // ==================================================

    public const string PqcSignatureAlgorithm =
        "ML-DSA-65";

    public const string PqcKeyExchangeAlgorithm =
        "ML-KEM-768";

    // ==================================================
    // AUTOMATIC JWT KEY ROTATION
    // ==================================================

    public static TimeSpan PqcKeyRotationInterval =>
        TimeSpan.FromDays(30);

    public static TimeSpan PqcKeyRotationCheckInterval =>
        TimeSpan.FromSeconds(30);

    public static TimeSpan PqcKeyOverlap =>
        TimeSpan.FromMinutes(5);

    // Required by the unused legacy JWT key store.
    // Not used for active JWT authentication.

    public const int JwtKeySizeBytes = 64;
}
