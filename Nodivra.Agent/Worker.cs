using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Globalization;
using System.Net.Http.Headers;
using System.Text.Json;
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

        var device = WindowsInventoryReader.Read(_logger);

        await WindowsExtendedInventoryReader.EnrichAsync(
            device,
            _logger,
            stoppingToken);

        var identity =
            NodivraAgentIdentity.LoadOrCreate(_configuration);

        using var pqcIdentity =
            NodivraAgentPqcIdentity.LoadOrCreate(
                _configuration,
                identity.AgentId);

        _logger.LogInformation(
            "NODIVRA PQC | Agent algorithm: {Algorithm}",
            NodivraAgentPqcProtocol.Algorithm);

        _logger.LogInformation(
            "NODIVRA PQC | Agent KeyId: {KeyId}",
            pqcIdentity.GetKeyId());

        _logger.LogInformation(
            "NODIVRA Agent | Computer: {Computer} | Agent ID: {AgentId}",
            device.ComputerName,
            identity.AgentId);

        var enrollmentFile = Path.Combine(
            NodivraAgentIdentity.GetDirectory(_configuration),
            "enrollment.token");

        using var client =
            _clients.CreateClient("NodivraApi");

        var enrolled = false;

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    // ==============================================
                    // RECOVER INTERRUPTED KEY ROTATION
                    // ==============================================

                    if (pqcIdentity.HasPendingRotation)
                    {
                        var recovered =
                            await pqcIdentity.TryRotateAsync(
                                client,
                                _logger,
                                allowNewRotation: false,
                                cancellationToken: stoppingToken);

                        if (!recovered)
                        {
                            await Task.Delay(
                                TimeSpan.FromSeconds(
                                    Random.Shared.Next(30, 46)),
                                stoppingToken);

                            continue;
                        }
                    }
                    if (!enrolled)
                    {
                        var enrollmentToken =
                            _configuration["Agent:EnrollmentToken"];

                        if (File.Exists(enrollmentFile))
                        {
                            enrollmentToken =
                                (await File.ReadAllTextAsync(
                                    enrollmentFile,
                                    stoppingToken)).Trim();
                        }

                        var enrollmentRequest = new AgentEnrollmentRequest
                        {
                            AgentId = identity.AgentId,
                            ComputerName = device.ComputerName,
                            AgentKey = identity.AgentKey,
                            EnrollmentToken = enrollmentToken
                        };

                        pqcIdentity.AddEnrollmentProof(
                            enrollmentRequest);

                        if (OperatingSystem.IsWindows() &&
                            _configuration["DOTNET_ENVIRONMENT"] == "Development" &&
                            client.BaseAddress?.IsLoopback == true &&
                            string.IsNullOrWhiteSpace(enrollmentToken))
                        {
                            enrollmentRequest.DevelopmentProof =
                                Convert.ToBase64String(
                                    ProtectedData.Protect(
                                        enrollmentRequest.GetDevelopmentBinding(),
                                        null,
                                        DataProtectionScope.CurrentUser));
                        }

                        using var enrollmentResponse =
                            await client.PostAsJsonAsync(
                                "api/agents/enroll",
                                enrollmentRequest,
                                stoppingToken);

                        if (!enrollmentResponse.IsSuccessStatusCode)
                        {
                            _logger.LogWarning(
                                "NODIVRA registratie geweigerd: HTTP {Status}",
                                (int)enrollmentResponse.StatusCode);

                            await Task.Delay(
                                TimeSpan.FromSeconds(
                                    Random.Shared.Next(30, 46)),
                                stoppingToken);

                            continue;
                        }

                        enrolled = true;

                        if (File.Exists(enrollmentFile))
                            File.Delete(enrollmentFile);

                        _logger.LogInformation(
                            "NODIVRA Agent registratie succesvol.");
                    }

                    device.TimestampUtc = DateTimeOffset.UtcNow;

                    // ==============================================
                    // SERIALIZE HEARTBEAT
                    // ==============================================

                    var payload = JsonSerializer.SerializeToUtf8Bytes(
                        device,
                        new JsonSerializerOptions(
                            JsonSerializerDefaults.Web));

                    if (payload.Length >
                        NodivraAgentPqcProtocol.MaxHeartbeatBytes)
                    {
                        _logger.LogError(
                            "NODIVRA PQC | Heartbeat exceeds maximum size.");

                        await Task.Delay(
                            TimeSpan.FromSeconds(30),
                            stoppingToken);

                        continue;
                    }

                    // ==============================================
                    // POST-QUANTUM SIGNING DATA
                    // ==============================================

                    var timestamp =
                        device.TimestampUtc.ToUnixTimeSeconds();

                    var nonce =
                        RandomNumberGenerator.GetBytes(
                            NodivraAgentPqcProtocol.NonceSize);

                    var keyId =
                        Convert.FromHexString(
                            pqcIdentity.GetKeyId());

                    var payloadHash =
                        SHA512.HashData(payload);

                    var signingData =
                        NodivraAgentPqcProtocol.CreateHeartbeatData(
                            identity.AgentId,
                            keyId,
                            timestamp,
                            nonce,
                            payloadHash);

                    // ==============================================
                    // ML-DSA-65 DIGITAL SIGNATURE
                    // ==============================================

                    var signature =
                        pqcIdentity.Sign(signingData);

                    // ==============================================
                    // SECURED HTTP REQUEST
                    // ==============================================

                    using var request =
                        new HttpRequestMessage(
                            HttpMethod.Post,
                            "api/agents/heartbeat");

                    request.Headers.Add(
                        NodivraAgentPqcProtocol.AgentIdHeader,
                        identity.AgentId.ToString("D"));

                    request.Headers.Add(
                        NodivraAgentPqcProtocol.AlgorithmHeader,
                        NodivraAgentPqcProtocol.Algorithm);

                    request.Headers.Add(
                        NodivraAgentPqcProtocol.KeyIdHeader,
                        Convert.ToHexString(keyId));

                    request.Headers.Add(
                        NodivraAgentPqcProtocol.TimestampHeader,
                        timestamp.ToString(
                            CultureInfo.InvariantCulture));

                    request.Headers.Add(
                        NodivraAgentPqcProtocol.NonceHeader,
                        Convert.ToHexString(nonce));

                    request.Headers.Add(
                        NodivraAgentPqcProtocol.SignatureHeader,
                        Convert.ToBase64String(signature));

                    // Send exactly the bytes that were signed.

                    request.Content =
                        new ByteArrayContent(payload);

                    request.Content.Headers.ContentType =
                        new MediaTypeHeaderValue(
                            "application/json")
                        {
                            CharSet = "utf-8"
                        };

                    using var response =
                        await client.SendAsync(
                            request,
                            stoppingToken);

                    if (response.IsSuccessStatusCode)
                    {
                        _logger.LogInformation(
                            "NODIVRA PQC | ML-DSA-65 HEARTBEAT SUCCESS | " +
                            "Computer: {Computer} | Time: {Time}",
                            device.ComputerName,
                            device.TimestampUtc);

                        // ==============================================
                        // AUTOMATIC POST-QUANTUM KEY ROTATION
                        // ==============================================

                        if (pqcIdentity.IsRotationDue())
                        {
                            await pqcIdentity.TryRotateAsync(
                                client,
                                _logger,
                                allowNewRotation: true,
                                cancellationToken: stoppingToken);
                        }
                    }
                    else if (response.StatusCode ==
                             HttpStatusCode.Unauthorized)
                    {
                        enrolled = false;

                        _logger.LogWarning(
                            "NODIVRA Agent authenticatie geweigerd.");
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
                        "NODIVRA API niet bereikbaar.");
                }
                catch (TaskCanceledException ex)
                    when (!stoppingToken.IsCancellationRequested)
                {
                    _logger.LogWarning(
                        ex,
                        "NODIVRA API timeout.");
                }

                await Task.Delay(
                    TimeSpan.FromSeconds(
                        Random.Shared.Next(30, 46)),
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
