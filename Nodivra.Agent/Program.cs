using Nodivra.Agent;
using Nodivra.Shared;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging.EventLog;

var enrollmentMode =
    args.Contains("--enroll");

var recoveryMode =
    args.Contains("--recover");

if (enrollmentMode && recoveryMode)
{
    Console.Error.WriteLine(
        "NODIVRA | Invalid startup mode.");

    Environment.ExitCode = 1;

    return;
}


var isWindowsService =
    OperatingSystem.IsWindows() &&
    WindowsServiceHelpers.IsWindowsService();

var builder =
    Host.CreateApplicationBuilder(
        new HostApplicationBuilderSettings
        {
            Args = args.Where(a =>
                a != "--enroll" &&
                a != "--recover").ToArray(),

            ContentRootPath =
                isWindowsService
                    ? AppContext.BaseDirectory
                    : null
        });

// ==============================================
// WINDOWS SERVICE HOSTING
// ==============================================

if (OperatingSystem.IsWindows() &&
    isWindowsService)
{
    if (enrollmentMode ||
        recoveryMode ||
        builder.Environment.IsDevelopment())
    {
        throw new InvalidOperationException(
            "NODIVRA SERVICE | Invalid Agent service mode.");
    }

    builder.Services.AddWindowsService(options =>
    {
        options.ServiceName =
            NodivraServiceIdentity.AgentServiceName;
    });

    builder.Logging.AddFilter<EventLogLoggerProvider>(
        "Nodivra",
        LogLevel.Information);
}


// ==============================================
// INSTALLED PRODUCTION CONFIGURATION
// ==============================================
    if (!builder.Environment.IsDevelopment())
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "NODIVRA | Production requires Windows.");
        }

        if (!enrollmentMode &&
            !recoveryMode &&
            !isWindowsService)
        {
            throw new InvalidOperationException(
                "NODIVRA SERVICE | Production Agent must " +
                "run as a Windows service.");
        }

        NodivraServiceIdentity.Require(
            NodivraDeploymentPaths.Agent);

        NodivraProductionLayout.ValidateRuntime(
            NodivraDeploymentPaths.Agent);

        var configurationPath =
            NodivraDeploymentPaths.RequireConfigurationFile(
                NodivraDeploymentPaths.Agent);

        builder.Configuration.AddJsonFile(
        configurationPath,
        optional: false,
        reloadOnChange: false);

        var provider =
            ((IConfigurationRoot)builder.Configuration)
                .Providers.Last();

        // Require an explicit installed API address.
        // Never use the development localhost default
        // because production configuration is missing.

        if (!provider.TryGet(
                "Api:BaseUrl",
                out var apiUrl) ||

            string.IsNullOrWhiteSpace(apiUrl))
        {
            throw new InvalidOperationException(
                "NODIVRA | Installed Agent API " +
                "address is missing.");
        }

        var endpoint =
            NodivraTlsPolicy.RequireHttpsUri(apiUrl);

        if (endpoint.AbsolutePath != "/" ||
            !string.IsNullOrEmpty(endpoint.Query) ||
            !string.IsNullOrEmpty(endpoint.Fragment))
        {
            throw new InvalidOperationException(
                "NODIVRA | Invalid production API origin.");
        }

        if (!string.IsNullOrWhiteSpace(
                builder.Configuration[
                    "Agent:EnrollmentToken"]))
        {
            throw new InvalidOperationException(
                "NODIVRA | Persistent enrollment tokens " +
                "are not permitted in production configuration.");
        }

        var stateDirectory =
            NodivraDeploymentPaths.GetStateDirectory(
                NodivraDeploymentPaths.Agent);

        if (!Directory.Exists(stateDirectory))
        {
            throw new InvalidOperationException(
                "NODIVRA | Agent state directory " +
                "has not been provisioned.");
        }

        builder.Configuration.AddInMemoryCollection(
            new Dictionary<string, string?>
            {
                ["Agent:StateDirectory"] =
                    stateDirectory
            });

        Console.WriteLine(
            "NODIVRA DEPLOYMENT | Component: Agent");

        Console.WriteLine(
            $"NODIVRA DEPLOYMENT | " +
            $"Configuration: {configurationPath}");

        Console.WriteLine(
            $"NODIVRA DEPLOYMENT | " +
            $"State directory: {stateDirectory}");
    }
    else
    {
        Console.WriteLine(
            "NODIVRA DEPLOYMENT | Development configuration");
    }


    // ==============================================
    // NODIVRA TLS SECURITY POLICY
    // ==============================================

    var isDevelopment =
        builder.Environment.IsDevelopment();

    var requireTls13 =
        !isDevelopment ||
        builder.Configuration.GetValue<bool>(
            NodivraTlsPolicy.RequireTls13ConfigurationKey,
            NodivraTlsPolicy.DefaultRequireTls13);

    var requireHybridOnly =
        builder.Configuration.GetValue<bool>(
            NodivraWindowsTlsPolicy
                .RequireHybridOnlyConfigurationKey,
            false);

    var requireHybridPreferred =
        !isDevelopment || requireHybridOnly;


    if (isDevelopment ||
        enrollmentMode ||
        recoveryMode)
    {
        await NodivraWindowsTlsPolicy.ValidateAsync(
            requireTls13,

            requireHybridPreferred:
                requireHybridPreferred,

            requireHybridOnly:
                requireHybridOnly,

            writeLog:
                Console.WriteLine);
    }
    else
    {
        builder.Services.AddNodivraStartupCheck(
            (services, cancellationToken) =>
            {
                var logger = services
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger("Nodivra.Tls");

                return NodivraWindowsTlsPolicy.ValidateAsync(
                    requireTls13,

                    requireHybridPreferred:
                        requireHybridPreferred,

                    requireHybridOnly:
                        requireHybridOnly,

                    writeLog:
                        message => logger.LogInformation(
                            "{TlsMessage}",
                            message));
            });
    }

    Console.WriteLine(
    "NODIVRA TLS | Component: Nodivra.Agent");

    Console.WriteLine(
        $"NODIVRA TLS | Allowed protocols: " +
        $"{NodivraTlsPolicy.GetProtocols(requireTls13)}");

    Console.WriteLine(
        $"NODIVRA TLS | Preferred key exchange: " +
        $"{NodivraTlsPolicy.PreferredKeyExchangeGroup}");

    // ==============================================
    // EXCLUSIVE AGENT PROCESS
    // ==============================================

    using var processLock =
        NodivraAgentRecovery.AcquireStateLock(
            builder.Configuration);


// ==============================================
// SECURE NODIVRA API CONNECTION
// ==============================================

var productionApiOrigin =
    isDevelopment
        ? null
        : NodivraTlsPolicy.RequireProductionApiOrigin(
            builder.Configuration["Api:BaseUrl"]);

builder.Services.AddHttpClient(
    "NodivraApi",
    client =>
    {
        client.BaseAddress =
            productionApiOrigin ??
            NodivraTlsPolicy.RequireHttpsUri(
                builder.Configuration["Api:BaseUrl"]);

        client.Timeout =
            TimeSpan.FromSeconds(10);
    })

    .ConfigurePrimaryHttpMessageHandler(
        services =>
        {
            var logger = services
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger("Nodivra.Tls");

            return NodivraTlsPolicy.CreateApiHandler(
                requireTls13,

                message => logger.LogInformation(
                    "{TlsMessage}",
                    message),

                disableTlsResumption:
                    requireHybridPreferred,

                productionApiOrigin:
                    productionApiOrigin);
        });

// ==============================================
// AUTOMATIC AGENT STARTUP
// ==============================================

builder.Services.AddHostedService<Worker>();


    // ==============================================
    // PRODUCTION AGENT IDENTITY CHECK
    // ==============================================

    if (!isDevelopment &&
        !enrollmentMode &&
        !recoveryMode)
    {
        builder.Services.AddNodivraStartupCheck(
            (services, cancellationToken) =>
            {
                var logger = services
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger("Nodivra.Agent");

                var identity =
                    NodivraAgentIdentity.LoadOrCreate(
                        builder.Configuration);

                using var pqcIdentity =
                    NodivraAgentPqcIdentity.LoadOrCreate(
                        builder.Configuration,
                        identity.AgentId);

                logger.LogInformation(
                    "NODIVRA SERVICE | Agent identity SUCCESS");

                logger.LogInformation(
                    "NODIVRA PQC | Agent KeyId: {KeyId}",
                    pqcIdentity.GetKeyId());

                return Task.CompletedTask;
            });
    }

    // ==============================================
    // SECURE RECOVERY MODE
    // ==============================================

    if (recoveryMode)
    {
        using var host = builder.Build();

        try
        {
            var token =
                NodivraAgentRecovery.ReadRecoveryToken();

            await NodivraAgentRecovery.RecoverAsync(
                host.Services
                    .GetRequiredService<IHttpClientFactory>(),

                host.Services
                    .GetRequiredService<IConfiguration>(),

                token);

            Environment.ExitCode = 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(
                $"NODIVRA recovery failed: " +
                $"{ex.GetType().Name}");

            Environment.ExitCode = 1;
        }

        return;
    }

    // ==============================================
    // EXISTING INSTALLER ENROLLMENT
    // ==============================================

    if (enrollmentMode)
    {
        using var host = builder.Build();

        try
        {
            if (!Console.IsInputRedirected)
            {
                throw new InvalidOperationException(
                    "Enrollment requires installer input.");
            }

            var token = Console.ReadLine();

            if (string.IsNullOrWhiteSpace(token))
            {
                throw new InvalidOperationException(
                    "Enrollment token missing.");
            }

            await NodivraAgentInstaller.RegisterAsync(
                host.Services
                    .GetRequiredService<IHttpClientFactory>(),

                host.Services
                    .GetRequiredService<IConfiguration>(),

                token);

            Environment.ExitCode = 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(
                $"NODIVRA installation failed: " +
                $"{ex.GetType().Name}");

            Environment.ExitCode = 1;
        }

        return;
    }

    // ==============================================
    // NORMAL AGENT SERVICE
    // ==============================================

    using var application = builder.Build();

    await application.RunAsync();
