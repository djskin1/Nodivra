using Microsoft.Extensions.Configuration;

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
}
