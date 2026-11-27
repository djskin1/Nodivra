using System.Net;
using System.Net.Http.Json;
using Nodivra.Shared;

namespace Nodivra.Agent;

public sealed class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly IHttpClientFactory _clients;
    private readonly IConfiguration _configuration;

    public Worker(
        ILogger<Worker> logger,
        IHttpClientFactory clients,
        IConfiguration configuration)
    {
        _logger = logger;
        _clients = clients;
        _configuration = configuration;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "NODIVRA Agent wordt gestart...");

        // Bestaande inventarisatie behouden.
        var device = WindowsInventoryReader.Read(_logger);

        await WindowsExtendedInventoryReader.EnrichAsync(
            device,
            _logger,
            stoppingToken);

        _logger.LogInformation(
            "Computer: {Computer} | Windows: {OS} | " +
            "Release: {Release} | Agent: {Version}",
            device.ComputerName,
            device.OperatingSystem,
            device.WindowsRelease,
            device.AgentVersion);

        using var client =
            _clients.CreateClient("NodivraApi");

        var missingKeyReported = false;

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var key = _configuration["Agent:ApiKey"];

                // Geen geldige sleutel?
                // Agent blijft draaien maar verzendt
                // geen onbeveiligde heartbeat.
                if (!ValidKey(key))
                {
                    if (!missingKeyReported)
                    {
                        _logger.LogWarning(
                            "Agent API-sleutel ontbreekt of is ongeldig. " +
                            "Heartbeats zijn tijdelijk gepauzeerd.");

                        missingKeyReported = true;
                    }

                    await Task.Delay(
                        TimeSpan.FromSeconds(30),
                        stoppingToken);

                    continue;
                }

                missingKeyReported = false;

                device.TimestampUtc = DateTimeOffset.UtcNow;

                try
                {
                    using var request =
                        new HttpRequestMessage(
                            HttpMethod.Post,
                            "api/agents/heartbeat");

                    request.Headers.Add(
                        "X-Nodivra-Agent-Token",
                        key);

                    request.Content = JsonContent.Create(device);

                    using var response =
                        await client.SendAsync(
                            request,
                            stoppingToken);

                    if (response.IsSuccessStatusCode)
                    {
                        _logger.LogInformation(
                            "Heartbeat verzonden: {Computer} | {Time}",
                            device.ComputerName,
                            device.TimestampUtc);
                    }
                    else if (
                        response.StatusCode ==
                        HttpStatusCode.Unauthorized)
                    {
                        _logger.LogWarning(
                            "Agent geweigerd (401): " +
                            "controleer de API-sleutel.");
                    }
                    else
                    {
                        _logger.LogWarning(
                            "Heartbeat afgewezen: HTTP {StatusCode}",
                            (int)response.StatusCode);
                    }
                }
                catch (HttpRequestException ex)
                {
                    _logger.LogWarning(
                        ex,
                        "API niet bereikbaar; agent probeert opnieuw.");
                }
                catch (TaskCanceledException ex)
                    when (!stoppingToken.IsCancellationRequested)
                {
                    _logger.LogWarning(
                        ex,
                        "API-timeout; agent probeert opnieuw.");
                }

                await Task.Delay(
                    TimeSpan.FromSeconds(30),
                    stoppingToken);
            }
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            _logger.LogInformation(
                "NODIVRA Agent wordt gestopt.");
        }
    }

    private static bool ValidKey(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > 128)
        {
            return false;
        }

        try
        {
            return Convert.FromBase64String(value).Length == 32;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}