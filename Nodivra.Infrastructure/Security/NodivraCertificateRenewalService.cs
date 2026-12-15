
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Nodivra.Infrastructure.Security;

public sealed class NodivraCertificateRenewalService
    : BackgroundService
{
    private static readonly TimeSpan CheckInterval =
        TimeSpan.FromMinutes(5);

    private readonly NodivraKestrelCertificateBinding
        _binding;

    private readonly IConfiguration _configuration;

    private readonly string _configurationPath;

    private readonly Action _validateConfigurationAccess;

    private readonly ILogger<NodivraCertificateRenewalService>
        _logger;

    private readonly string _certificateDnsName;

    private int _lastWarningLevel = -1;

    private DateTime _lastWarningUtc = DateTime.MinValue;

    public NodivraCertificateRenewalService(
        NodivraKestrelCertificateBinding binding,
        IConfiguration configuration,
        string configurationPath,
        Action validateConfigurationAccess,
        ILogger<NodivraCertificateRenewalService> logger)
    {
        _binding = binding;

        _configuration = configuration;

        _configurationPath = configurationPath;

        _validateConfigurationAccess =
            validateConfigurationAccess;

        _logger = logger;

        _certificateDnsName =
            configuration["Tls:CertificateDnsName"]?.Trim()

            ?? throw new InvalidOperationException(
                "NODIVRA TLS | Certificate DNS name missing.");
    }

    // ==================================================
    // AUTOMATIC CERTIFICATE MONITORING
    // ==================================================

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "NODIVRA TLS | Automatic certificate " +
            "renewal monitoring enabled.");

        _logger.LogInformation(
            "NODIVRA TLS | Certificate check interval: {Interval}",
            CheckInterval);

        using var timer =
            new PeriodicTimer(CheckInterval);

        try
        {
            while (await timer.WaitForNextTickAsync(
                       stoppingToken))
            {
                CheckActiveCertificate();

                CheckRenewal();

                CheckExpiration();
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal service shutdown.
        }
    }

    // ==================================================
    // PERIODIC ACTIVE CERTIFICATE TRUST VALIDATION
    // ==================================================

    private void CheckActiveCertificate()
    {
        try
        {
            _binding.RevalidateActiveCertificate(
                message => _logger.LogDebug(
                    "{TlsMessage}",
                    message));

            _logger.LogInformation(
                "NODIVRA TLS | ACTIVE CERTIFICATE TRUST SUCCESS");
        }
        catch (Exception ex)
        {
            _logger.LogCritical(
                ex,

                "NODIVRA TLS | ACTIVE CERTIFICATE TRUST FAILED. " +
                "New TLS handshakes are blocked until " +
                "certificate trust is restored.");
        }
    }

    // ==================================================
    // READ APPROVED RENEWAL CERTIFICATE
    // ==================================================

    private string ReadApprovedFingerprint()
    {
        // Verify the existing production file ACL.

        _validateConfigurationAccess();

        // Read a separate configuration snapshot.
        // Never reload the entire application configuration.

        using var installed =
            new ConfigurationManager();

        installed.AddJsonFile(
            _configurationPath,
            optional: false,
            reloadOnChange: false);

        var dnsName =
            installed["Tls:CertificateDnsName"]?.Trim();

        if (!string.Equals(
                dnsName,
                _certificateDnsName,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Runtime certificate DNS " +
                "changes are not permitted.");
        }

        var fingerprint =
            installed["Tls:CertificateSha256"]?.Trim();

        if (fingerprint is not { Length: 64 } ||
            !fingerprint.All(Uri.IsHexDigit))
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Invalid approved fingerprint.");
        }

        return fingerprint;
    }

    // ==================================================
    // VALIDATE AND ACTIVATE REPLACEMENT
    // ==================================================

    private void CheckRenewal()
    {
        try
        {
            var approvedFingerprint =
                ReadApprovedFingerprint();

            var renewed =
                _binding.RenewIfApproved(
                    _configuration,
                    approvedFingerprint,

                    message => _logger.LogInformation(
                        "{TlsMessage}",
                        message));

            if (renewed)
            {
                _lastWarningLevel = -1;

                _lastWarningUtc = DateTime.MinValue;

                _logger.LogInformation(
                    "NODIVRA TLS | Replacement certificate " +
                    "activated for new connections.");
            }
        }
        catch (Exception ex)
        {
            // Do not discard the existing certificate
            // when replacement validation fails.

            _logger.LogError(
                ex,
                "NODIVRA TLS | Certificate renewal check failed. " +
                "Existing certificate remains selected.");
        }
    }

    // ==================================================
    // CERTIFICATE EXPIRATION WARNINGS
    // ==================================================

    private void CheckExpiration()
    {
        var status =
            _binding.GetCertificateStatus();

        var now = DateTime.UtcNow;

        var remainingDays =
            (status.ExpiresUtc - now).TotalDays;

        var warningLevel =
            remainingDays <= 0 ? 3 :
            remainingDays <= 7 ? 2 :
            remainingDays <= 30 ? 1 :
            0;

        if (warningLevel == _lastWarningLevel &&
            now - _lastWarningUtc < TimeSpan.FromDays(1))
        {
            return;
        }

        _lastWarningLevel = warningLevel;

        _lastWarningUtc = now;

        if (warningLevel == 3)
        {
            _logger.LogCritical(
                "NODIVRA TLS | Active certificate expired. " +
                "New TLS connections will be rejected. " +
                "SHA-256: {Sha256} | Expired: {ExpiresUtc}",
                status.Sha256,
                status.ExpiresUtc);

            return;
        }

        if (warningLevel == 2)
        {
            _logger.LogCritical(
                "NODIVRA TLS | Certificate expires within 7 days. " +
                "Remaining days: {RemainingDays:F1} | " +
                "Expires: {ExpiresUtc}",
                remainingDays,
                status.ExpiresUtc);

            return;
        }

        if (warningLevel == 1)
        {
            _logger.LogWarning(
                "NODIVRA TLS | Certificate renewal required. " +
                "Remaining days: {RemainingDays:F1} | " +
                "Expires: {ExpiresUtc}",
                remainingDays,
                status.ExpiresUtc);

            return;
        }

        _logger.LogInformation(
            "NODIVRA TLS | Active certificate expiration check SUCCESS. " +
            "Remaining days: {RemainingDays:F1} | " +
            "Expires: {ExpiresUtc}",
            remainingDays,
            status.ExpiresUtc);
    }
}
