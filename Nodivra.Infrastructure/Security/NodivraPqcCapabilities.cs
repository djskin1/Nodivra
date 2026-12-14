
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;

namespace Nodivra.Infrastructure.Security;

public static class NodivraPqcCapabilities
{
    public static void Check(
        ILogger logger,
        string component, bool pqcJwtEnabled)
    {
        logger.LogInformation(
            "NODIVRA CRYPTO | Component: {Component}",
            component);

        logger.LogInformation(
            "NODIVRA CRYPTO | Active JWT algorithm: {Algorithm}",
            NodivraCryptoPolicy.GetJwtAlgorithm(pqcJwtEnabled));

        logger.LogInformation(
            "NODIVRA CRYPTO | Operating system: {OS}",
            Environment.OSVersion.VersionString);

        TestMLDsa(logger);
        TestMLKem(logger);

        logger.LogInformation(
            "NODIVRA CRYPTO | PQC authentication active: {Enabled}",
            pqcJwtEnabled);
    }

    // Experimental .NET PQC APIs:
    // uitsluitend voor geïsoleerde zelftests.
#pragma warning disable SYSLIB5006

    private static void TestMLDsa(ILogger logger)
    {
        try
        {
            if (!MLDsa.IsSupported)
            {
                logger.LogWarning(
                    "NODIVRA PQC | ML-DSA not supported.");

                return;
            }

            using var key = MLDsa.GenerateKey(
                MLDsaAlgorithm.MLDsa65);

            var data = RandomNumberGenerator.GetBytes(64);

            var signature = key.SignData(data);

            using var publicKey =
                MLDsa.ImportMLDsaPublicKey(
                    MLDsaAlgorithm.MLDsa65,
                    key.ExportMLDsaPublicKey());

            var valid = publicKey.VerifyData(
                data, signature);

            // Controleer of gewijzigde data wordt geweigerd.
            data[0] ^= 1;

            var tamperedAccepted =
                publicKey.VerifyData(data, signature);

            if (!valid || tamperedAccepted)
            {
                throw new CryptographicException(
                    "ML-DSA-65 self-test failed.");
            }

            logger.LogInformation(
                "NODIVRA PQC | ML-DSA-65 | SELF-TEST SUCCESS");
        }
        catch (Exception ex) when (
            ex is CryptographicException or NotSupportedException)
        {
            logger.LogError(
                ex,
                "NODIVRA PQC | ML-DSA-65 | SELF-TEST FAILED");
        }
    }

    private static void TestMLKem(ILogger logger)
    {
        byte[]? sharedSecret = null;
        byte[]? recoveredSecret = null;

        try
        {
            if (!MLKem.IsSupported)
            {
                logger.LogWarning(
                    "NODIVRA PQC | ML-KEM not supported.");

                return;
            }

            using var key = MLKem.GenerateKey(
                MLKemAlgorithm.MLKem768);

            key.Encapsulate(
                out var ciphertext,
                out var secret);

            sharedSecret = secret;

            recoveredSecret = key.Decapsulate(ciphertext);

            if (!CryptographicOperations.FixedTimeEquals(
                    sharedSecret,
                    recoveredSecret))
            {
                throw new CryptographicException(
                    "ML-KEM-768 self-test failed.");
            }

            logger.LogInformation(
                "NODIVRA PQC | ML-KEM-768 | SELF-TEST SUCCESS");
        }
        catch (Exception ex) when (
            ex is CryptographicException or NotSupportedException)
        {
            logger.LogError(
                ex,
                "NODIVRA PQC | ML-KEM-768 | SELF-TEST FAILED");
        }
        finally
        {
            if (sharedSecret is not null)
            {
                CryptographicOperations.ZeroMemory(
                    sharedSecret);
            }

            if (recoveredSecret is not null)
            {
                CryptographicOperations.ZeroMemory(
                    recoveredSecret);
            }
        }
    }

#pragma warning restore SYSLIB5006
}
