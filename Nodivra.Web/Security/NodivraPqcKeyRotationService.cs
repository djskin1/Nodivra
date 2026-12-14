
using Nodivra.Infrastructure.Security;

namespace Nodivra.Web.Security;

public sealed class NodivraPqcKeyRotationService
    : BackgroundService
{
    private readonly NodivraPqcJwtKeyStore _keyStore;

    private readonly ILogger<NodivraPqcKeyRotationService>
        _logger;

    public NodivraPqcKeyRotationService(
        NodivraPqcJwtKeyStore keyStore,
        ILogger<NodivraPqcKeyRotationService> logger)
    {
        _keyStore = keyStore;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "NODIVRA PQC | Automatic key rotation enabled.");

        _logger.LogInformation(
            "NODIVRA PQC | Rotation interval: {Interval}",
            NodivraCryptoPolicy.PqcKeyRotationInterval);

        using var timer = new PeriodicTimer(
            NodivraCryptoPolicy.PqcKeyRotationCheckInterval);

        try
        {
            while (await timer.WaitForNextTickAsync(
                stoppingToken))
            {
                try
                {
                    var keyId = _keyStore.RotateIfDue();

                    if (keyId is not null)
                    {
                        _logger.LogInformation(
                            "NODIVRA PQC | ML-DSA-65 KEY ROTATION SUCCESS | KeyId: {KeyId}",
                            keyId);
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogError(
                        ex,
                        "NODIVRA PQC | Key rotation or cleanup failed.");
                }
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            _logger.LogInformation(
                "NODIVRA PQC | Key rotation service stopped.");
        }
    }
}
