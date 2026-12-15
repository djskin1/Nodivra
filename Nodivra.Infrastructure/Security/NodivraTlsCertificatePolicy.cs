using Microsoft.Extensions.Configuration;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Nodivra.Infrastructure.Security;

public static class NodivraTlsCertificatePolicy
{
    public static void ValidateConfiguration(
        IConfiguration configuration,
        bool isDevelopment,
        Action<string> writeLog)
    {
        if (isDevelopment)
        {
            writeLog(
                "NODIVRA TLS | Certificate mode: Development");

            return;
        }

        var certificate =
            configuration.GetSection(
                "Kestrel:Certificates:Default");

        var subject =
            certificate["Subject"];

        var store =
            certificate["Store"];

        var location =
            certificate["Location"];

        var allowInvalid =
            certificate.GetValue<bool>(
                "AllowInvalid",
                false);

        if (string.IsNullOrWhiteSpace(subject))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Production certificate " +
                "subject is missing.");
        }

        if (!string.Equals(
                store,
                "My",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Production certificates " +
                "must use the My certificate store.");
        }

        if (!string.Equals(
                location,
                "LocalMachine",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Production certificates " +
                "must use the LocalMachine certificate store.");
        }

        if (allowInvalid)
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Invalid production " +
                "certificates are not permitted.");
        }

        if (!string.IsNullOrWhiteSpace(
                certificate["Path"]) ||
            !string.IsNullOrWhiteSpace(
                certificate["KeyPath"]))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Production default certificates " +
                "must be loaded from the Windows certificate store.");
        }

        writeLog(
            "NODIVRA TLS | Certificate mode: Production");

        writeLog(
            "NODIVRA TLS | Certificate store: LocalMachine\\My");

        writeLog(
            $"NODIVRA TLS | Certificate subject: {subject}");


        writeLog(
            "NODIVRA TLS | Certificate configuration SUCCESS");
    }

    // ==================================================
    // PRODUCTION CERTIFICATE VALIDATION
    // ==================================================

    public static void ValidateInstalledCertificate(
    IConfiguration configuration,
    Action<string> writeLog)
    {
        using var certificate =
            LoadInstalledCertificate(
                configuration,
                writeLog);
    }

    // ==================================================
    // LOAD EXACT VALIDATED PRODUCTION CERTIFICATE
    // ==================================================

    public static X509Certificate2 LoadInstalledCertificate(
        IConfiguration configuration,
        Action<string> writeLog,
        string? approvedFingerprint = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "NODIVRA TLS | Windows certificate store required.");
        }

        ValidateConfiguration(
            configuration,
            isDevelopment: false,
            writeLog: writeLog);

        var dnsName =
            configuration["Tls:CertificateDnsName"]?.Trim();

        var expectedHash = (approvedFingerprint ??
            configuration["Tls:CertificateSha256"])
            ?.Trim();

        if (string.IsNullOrWhiteSpace(dnsName) ||
            Uri.CheckHostName(dnsName) != UriHostNameType.Dns)
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Valid certificate DNS name required.");
        }

        if (expectedHash is not { Length: 64 } ||
            !expectedHash.All(Uri.IsHexDigit))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Invalid certificate SHA-256 fingerprint.");
        }

        using var store = new X509Store(
            StoreName.My,
            StoreLocation.LocalMachine);

        store.Open(
            OpenFlags.ReadOnly |
            OpenFlags.OpenExistingOnly);

        var certificates =
            store.Certificates;

        X509Certificate2? retainedCertificate = null;

        try
        {
            var matches = certificates
                .Cast<X509Certificate2>()
                .Where(certificate =>
                    string.Equals(
                        certificate.GetCertHashString(
                            HashAlgorithmName.SHA256),

                        expectedHash,

                        StringComparison.OrdinalIgnoreCase))
                .ToArray();

            if (matches.Length != 1)
            {
                throw new CryptographicException(
                    "NODIVRA TLS | Expected production " +
                    "certificate not found uniquely.");
            }

            var certificate = matches[0];

            ValidateCertificate(
                certificate,
                dnsName,
                writeLog);

            writeLog(
                "NODIVRA TLS | Certificate SHA-256: " +
                certificate.GetCertHashString(
                    HashAlgorithmName.SHA256));

            writeLog(
                "NODIVRA TLS | Installed certificate " +
                "validation SUCCESS");

            // Transfer ownership of the validated certificate
            // to the caller.

            retainedCertificate = certificate;

            return certificate;
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                if (!ReferenceEquals(
                        certificate,
                        retainedCertificate))
                {
                    certificate.Dispose();
                }
            }
        }
    }

    // ==================================================
    // CERTIFICATE SECURITY CHECKS
    // ==================================================

    internal static void ValidateCertificate(
        X509Certificate2 certificate,
        string dnsName,
        Action<string> writeLog)
    {
        var now = DateTime.UtcNow;

        var notBefore =
            certificate.NotBefore.ToUniversalTime();

        var notAfter =
            certificate.NotAfter.ToUniversalTime();

        if (now < notBefore ||
            now >= notAfter)
        {
            throw new CryptographicException(
                "NODIVRA TLS | Certificate is not currently valid.");
        }

        if (!certificate.MatchesHostname(
                dnsName,
                allowWildcards: false,
                allowCommonName: false))
        {
            throw new CryptographicException(
                "NODIVRA TLS | Certificate DNS name mismatch.");
        }

        if (!certificate.HasPrivateKey)
        {
            throw new CryptographicException(
                "NODIVRA TLS | Certificate private key missing.");
        }

        // Reject CA certificates as server certificates.

        if (certificate.Extensions
            .OfType<X509BasicConstraintsExtension>()
            .Any(extension =>
                extension.CertificateAuthority))
        {
            throw new CryptographicException(
                "NODIVRA TLS | CA certificate cannot be " +
                "used as a server certificate.");
        }

        // Require explicit TLS Server Authentication EKU.

        const string serverAuthentication =
            "1.3.6.1.5.5.7.3.1";

        var serverAuthenticationAllowed =
            certificate.Extensions

                .OfType<X509EnhancedKeyUsageExtension>()

                .SelectMany(extension =>
                    extension.EnhancedKeyUsages.Cast<Oid>())

                .Any(oid =>
                    oid.Value == serverAuthentication);

        if (!serverAuthenticationAllowed)
        {
            throw new CryptographicException(
                "NODIVRA TLS | Server Authentication EKU missing.");
        }

        foreach (var usage in certificate.Extensions
                     .OfType<X509KeyUsageExtension>())
        {
            if (!usage.KeyUsages.HasFlag(
                    X509KeyUsageFlags.DigitalSignature))
            {
                throw new CryptographicException(
                    "NODIVRA TLS | Digital Signature " +
                    "key usage missing.");
            }
        }

        // Validate the Windows machine trust chain.

        using var chain =
            new X509Chain(useMachineContext: true);

        chain.ChainPolicy.RevocationMode =
            X509RevocationMode.Online;

        chain.ChainPolicy.RevocationFlag =
            X509RevocationFlag.ExcludeRoot;

        chain.ChainPolicy.VerificationFlags =
            X509VerificationFlags.NoFlag;

        chain.ChainPolicy.VerificationTime =
            now;

        chain.ChainPolicy.UrlRetrievalTimeout =
            TimeSpan.FromSeconds(10);

        chain.ChainPolicy.ApplicationPolicy.Add(
            new Oid(serverAuthentication));

        if (!chain.Build(certificate))
        {
            var errors = string.Join(
                ", ",
                chain.ChainStatus.Select(status =>
                    status.Status.ToString()));

            throw new CryptographicException(
                $"NODIVRA TLS | Certificate chain rejected: {errors}");
        }

        writeLog(
            "NODIVRA TLS | Certificate trust chain SUCCESS");

        // Verify actual private key access.

        ValidatePrivateKey(
            certificate,
            writeLog);

        var remainingDays =
            (notAfter - now).TotalDays;

        writeLog(
            $"NODIVRA TLS | Certificate DNS: {dnsName}");

        writeLog(
            $"NODIVRA TLS | Certificate issuer: {certificate.Issuer}");

        writeLog(
            $"NODIVRA TLS | Certificate expires: {notAfter:O}");

        writeLog(
            $"NODIVRA TLS | Certificate remaining days: " +
            $"{Math.Floor(remainingDays):0}");

        if (remainingDays <= 30)
        {
            writeLog(
                "NODIVRA TLS | WARNING: " +
                "Certificate renewal required.");
        }
    }

    // ==================================================
    // PRIVATE KEY ACCESS SELF-TEST
    // ==================================================

    private static void ValidatePrivateKey(
        X509Certificate2 certificate,
        Action<string> writeLog)
    {
        var challenge =
            RandomNumberGenerator.GetBytes(32);

        using var rsaPrivate =
            certificate.GetRSAPrivateKey();

        if (rsaPrivate is not null)
        {
            if (rsaPrivate.KeySize < 2048)
            {
                throw new CryptographicException(
                    "NODIVRA TLS | RSA key size rejected.");
            }

            using var rsaPublic =
                certificate.GetRSAPublicKey()
                ?? throw new CryptographicException(
                    "NODIVRA TLS | RSA public key missing.");

            var signature = rsaPrivate.SignData(
                challenge,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss);

            if (!rsaPublic.VerifyData(
                    challenge,
                    signature,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pss))
            {
                throw new CryptographicException(
                    "NODIVRA TLS | RSA private key self-test failed.");
            }

            writeLog(
                $"NODIVRA TLS | RSA certificate key: " +
                $"{rsaPrivate.KeySize} bits");

            writeLog(
                "NODIVRA TLS | Private key access SUCCESS");

            return;
        }

        using var ecdsaPrivate =
            certificate.GetECDsaPrivateKey();

        if (ecdsaPrivate is not null)
        {
            if (ecdsaPrivate.KeySize < 256)
            {
                throw new CryptographicException(
                    "NODIVRA TLS | ECDSA key size rejected.");
            }

            using var ecdsaPublic =
                certificate.GetECDsaPublicKey()
                ?? throw new CryptographicException(
                    "NODIVRA TLS | ECDSA public key missing.");

            var signature = ecdsaPrivate.SignData(
                challenge,
                HashAlgorithmName.SHA256);

            if (!ecdsaPublic.VerifyData(
                    challenge,
                    signature,
                    HashAlgorithmName.SHA256))
            {
                throw new CryptographicException(
                    "NODIVRA TLS | ECDSA private key self-test failed.");
            }

            writeLog(
                $"NODIVRA TLS | ECDSA certificate key: " +
                $"{ecdsaPrivate.KeySize} bits");

            writeLog(
                "NODIVRA TLS | Private key access SUCCESS");

            return;
        }

        throw new CryptographicException(
            "NODIVRA TLS | Unsupported or inaccessible " +
            "certificate private key.");
    }
}

