using System.Net.Http.Json;
using Nodivra.Shared;

namespace Nodivra.Agent;

public class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly string _agentToken;

    public Worker(
        ILogger<Worker> logger,
        IHttpClientFactory httpClientFactory,
        string agentToken)
    {
        _logger = logger;
        _httpClientFactory = httpClientFactory;
        _agentToken = agentToken;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "NODIVRA Agent wordt gestart...");

        // ==============================================
        // EXISTING INVENTORY COLLECTION
        // ==============================================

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
            _httpClientFactory.CreateClient("NodivraApi");

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                device.TimestampUtc = DateTimeOffset.UtcNow;

                try
                {
                    // ==================================
                    // AUTHENTICATED HEARTBEAT
                    // ==================================

                    using var request = new HttpRequestMessage(
                        HttpMethod.Post,
                        "api/agents/heartbeat");

                    request.Headers.Add(
                        "X-Nodivra-Agent-Token",
                        _agentToken);

                    request.Content = JsonContent.Create(device);

                    using var response = await client.SendAsync(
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
                        System.Net.HttpStatusCode.Unauthorized)
                    {
                        _logger.LogError(
                            "Agent-authenticatie geweigerd (401). " +
                            "Controleer of de agentsleutel geldig is.");
                    }
                    else if (
                        response.StatusCode ==
                        System.Net.HttpStatusCode.Conflict)
                    {
                        _logger.LogWarning(
                            "Apparaatkoppeling ontbreekt of " +
                            "er bestaat een naamconflict (409).");
                    }
                    else
                    {
                        _logger.LogWarning(
                            "API fout: HTTP {StatusCode}",
                            (int)response.StatusCode);
                    }
                }
                catch (HttpRequestException ex)
                {
                    _logger.LogWarning(
                        ex,
                        "Kan de NODIVRA API niet bereiken.");
                }
                catch (TaskCanceledException ex)
                    when (!stoppingToken.IsCancellationRequested)
                {
                    _logger.LogWarning(
                        ex,
                        "De API reageerde niet op tijd.");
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
}