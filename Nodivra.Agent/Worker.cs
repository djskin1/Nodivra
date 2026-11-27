using System.Net.Http.Json;
using System.Security.Cryptography;
using Nodivra.Shared;

namespace Nodivra.Agent;

public class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IHostEnvironment _environment;
    private readonly IConfiguration _configuration;

    public Worker(
        ILogger<Worker> logger,
        IHttpClientFactory httpClientFactory,
        IHostEnvironment environment,
        IConfiguration configuration)
    {
        _logger = logger;
        _httpClientFactory = httpClientFactory;
        _environment = environment;
        _configuration = configuration;
    }

    protected override async Task ExecuteAsync(
        CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "NODIVRA Agent wordt gestart...");

        // ==============================================
        // INVENTORY COLLECTION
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

        var waitingForRegistration = false;
        var authenticationErrorLogged = false;

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                // ======================================
                // LOAD AGENT CREDENTIAL
                // ======================================

                string agentToken;

                try
                {
                    agentToken = AgentTokenStore.Load(
                        _environment,
                        _configuration);

                    if (waitingForRegistration)
                    {
                        _logger.LogInformation(
                            "Agentsleutel gevonden. " +
                            "Beveiligde monitoring wordt gestart.");

                        waitingForRegistration = false;
                    }
                }
                catch (Exception ex) when (
                    ex is InvalidOperationException ||
                    ex is UnauthorizedAccessException ||
                    ex is IOException ||
                    ex is CryptographicException)
                {
                    if (!waitingForRegistration)
                    {
                        _logger.LogWarning(
                            ex,
                            "Agent heeft geen bruikbare " +
                            "registratie. Wachten op " +
                            "een geldige agentsleutel.");

                        waitingForRegistration = true;
                    }

                    // De Agent blijft actief.
                    // Controleer over 10 seconden opnieuw.
                    await Task.Delay(
                        TimeSpan.FromSeconds(10),
                        stoppingToken);

                    continue;
                }

                // ======================================
                // AUTHENTICATED HEARTBEAT
                // ======================================

                device.TimestampUtc = DateTimeOffset.UtcNow;

                try
                {
                    using var request =
                        new HttpRequestMessage(
                            HttpMethod.Post,
                            "api/agents/heartbeat");

                    request.Headers.Add(
                        "X-Nodivra-Agent-Token",
                        agentToken);

                    request.Content =
                        JsonContent.Create(device);

                    using var response =
                        await client.SendAsync(
                            request,
                            stoppingToken);

                    if (response.IsSuccessStatusCode)
                    {
                        authenticationErrorLogged = false;

                        _logger.LogInformation(
                            "Heartbeat verzonden: " +
                            "{Computer} | {Time}",
                            device.ComputerName,
                            device.TimestampUtc);
                    }
                    else if (
                        response.StatusCode ==
                        System.Net.HttpStatusCode.Unauthorized)
                    {
                        if (!authenticationErrorLogged)
                        {
                            _logger.LogWarning(
                                "Agent-authenticatie geweigerd (401). " +
                                "Controleer de agentsleutel " +
                                "in Nodivra.");

                            authenticationErrorLogged = true;
                        }
                    }
                    else if (
                        response.StatusCode ==
                        System.Net.HttpStatusCode.Forbidden)
                    {
                        _logger.LogWarning(
                            "Agent heeft onvoldoende " +
                            "rechten (403).");
                    }
                    else if (
                        response.StatusCode ==
                        System.Net.HttpStatusCode.Conflict)
                    {
                        _logger.LogWarning(
                            "Apparaatkoppeling ontbreekt " +
                            "of er bestaat een naamconflict (409).");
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
                        "Kan de NODIVRA API niet bereiken. " +
                        "De Agent probeert opnieuw.");
                }
                catch (TaskCanceledException ex)
                    when (!stoppingToken.IsCancellationRequested)
                {
                    _logger.LogWarning(
                        ex,
                        "API reageerde niet op tijd. " +
                        "De Agent probeert opnieuw.");
                }

                // ======================================
                // NEXT HEARTBEAT
                // ======================================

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