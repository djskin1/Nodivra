namespace Nodivra.Infrastructure.Security;

public static class NodivraCryptoPolicy
{
    // EXISTING SYMMETRIC AUTHENTICATION

    public const string JwtAlgorithm = "HS512";

    public const int JwtKeySizeBytes = 64;

    public const string JwtIssuer = "Nodivra.Web";

    public const string JwtAudience = "Nodivra.Api";

    public static TimeSpan JwtLifetime =>
        TimeSpan.FromMinutes(2);

    public static TimeSpan JwtClockSkew =>
        TimeSpan.FromSeconds(15);

    // POST-QUANTUM CRYPTOGRAPHY

    public const string PqcSignatureAlgorithm =
        "ML-DSA-65";

    public const string PqcKeyExchangeAlgorithm =
        "ML-KEM-768";

    public const bool PqcAuthenticationEnabled = true;

    public static bool UsePqcJwt(bool isDevelopment)
    {
        return isDevelopment &&
               PqcAuthenticationEnabled;
    }

    public static string GetJwtAlgorithm(bool usePqc)
    {
        return usePqc
            ? PqcSignatureAlgorithm
            : JwtAlgorithm;
    }
}
