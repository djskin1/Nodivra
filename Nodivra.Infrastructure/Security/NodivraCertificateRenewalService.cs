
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

    private int _lastWarningLevel = -1;

    private DateTime _lastWarningUtc =
        DateTime.MinValue;

    private string? _lastActiveFingerprint;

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
                CheckCertificateAuthorization();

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
    // CERTIFICATE AUTHORIZATION AND TRUST CONTROL
    // ==================================================

    private void CheckCertificateAuthorization()
    {
        try
        {
            // Validate the installed configuration ACL
            // before reading the authorized fingerprints.

            _validateConfigurationAccess();

            using var installed =
                new ConfigurationManager();

            installed.AddJsonFile(
                _configurationPath,
                optional: false,
                reloadOnChange: false);

            // Revalidate the authorized certificate.
            // Never reload unrelated application settings.

            _binding.RefreshAuthorizedCertificates(
                _configuration,
                installed,

                message => _logger.LogDebug(
                    "{TlsMessage}",
                    message));

            var status =
                _binding.GetCertificateStatus();

            if (!string.Equals(
                    status.Sha256,
                    _lastActiveFingerprint,
                    StringComparison.OrdinalIgnoreCase))
            {
                _lastActiveFingerprint =
                    status.Sha256;

                _lastWarningLevel = -1;

                _lastWarningUtc = DateTime.MinValue;

                _logger.LogInformation(
                    "NODIVRA TLS | Active certificate SHA-256: " +
                    "{Sha256}",
                    status.Sha256);
            }

            var pending =
                installed[
                    "Tls:PendingCertificateSha256"]?.Trim();

            if (!string.IsNullOrWhiteSpace(pending))
            {
                if (string.Equals(
                        pending,
                        status.Sha256,
                        StringComparison.OrdinalIgnoreCase))
                {
                    _logger.LogInformation(
                        "NODIVRA TLS | PENDING CERTIFICATE ACTIVE. " +
                        "Awaiting external verification and commit.");
                }
                else
                {
                    _logger.LogWarning(
                        "NODIVRA TLS | PENDING CERTIFICATE REJECTED. " +
                        "Committed certificate remains active.");
                }
            }

            _logger.LogInformation(
                "NODIVRA TLS | ACTIVE CERTIFICATE TRUST SUCCESS");
        }
        catch (Exception ex)
        {
            // Do not continue serving new connections
            // when authorization or trust cannot be verified.

            _binding.BlockActiveCertificate();

            _logger.LogCritical(
                ex,
                "NODIVRA TLS | CERTIFICATE AUTHORIZATION " +
                "OR TRUST FAILED. New TLS handshakes blocked.");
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
            now - _lastWarningUtc <
                TimeSpan.FromDays(1))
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
