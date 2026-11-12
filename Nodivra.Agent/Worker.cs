
namespace Nodivra.Agent;

public class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;

    public Worker(ILogger<Worker> logger)
    {
        _logger = logger;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        var device = WindowsInventoryReader.Read(_logger);

        _logger.LogInformation(
            "========== NODIVRA AGENT ==========");

        _logger.LogInformation(
            "Computer: {Name}", device.ComputerName);

        _logger.LogInformation(
            "Windows: {OS} | Release: {Release} | " +
            "Build: {Build} | Architectuur: {Arch}",
            device.OperatingSystem,
            device.WindowsRelease,
            device.OsBuild,
            device.OsArchitecture);

        foreach (var cpu in device.Processors)
        {
            _logger.LogInformation(
                "CPU: {Name} | {Cores} cores | {Threads} threads",
                cpu.Name, cpu.Cores, cpu.Threads);
        }

        _logger.LogInformation(
            "RAM totaal: {Ram:F2} GiB",
            device.TotalMemoryGiB);

        foreach (var module in device.MemoryModules)
        {
            _logger.LogInformation(
                "RAM module: {Size:F2} GiB | {Speed} MHz | {Part}",
                module.SizeGiB,
                module.SpeedMHz,
                module.PartNumber);
        }

        foreach (var gpu in device.Gpus)
        {
            _logger.LogInformation("GPU: {Gpu}", gpu);
        }

        foreach (var disk in device.StorageDevices)
        {
            _logger.LogInformation(
                "Storage: {Model} | {Size:F2} GiB",
                disk.Model, disk.SizeGiB);
        }

        foreach (var volume in device.Volumes)
        {

            _logger.LogInformation(
                "Volume {Drive} | {Total:F2} GiB | {Free:F2} GiB vrij",
                volume.DriveLetter,
                volume.TotalGiB,
                volume.FreeGiB);

        }

        _logger.LogInformation(
            "Agentversie: {Version}",
            device.AgentVersion);

        using var timer =
            new PeriodicTimer(TimeSpan.FromSeconds(30));

        try
        {
            do
            {
                device.TimestampUtc = DateTimeOffset.UtcNow;

                _logger.LogInformation(
                    "NODIVRA heartbeat: {Computer} | {Time}",
                    device.ComputerName,
                    device.TimestampUtc);
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Agent wordt netjes gestopt.
        }
    }
}