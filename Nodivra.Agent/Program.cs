
using Nodivra.Agent;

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

var builder =
    Host.CreateApplicationBuilder(
        args.Where(a =>
            a != "--enroll" &&
            a != "--recover").ToArray());

// ==============================================
// EXCLUSIVE AGENT PROCESS
// ==============================================

using var processLock =
    NodivraAgentRecovery.AcquireStateLock(
        builder.Configuration);

// ==============================================
// NODIVRA API CONNECTION
// ==============================================

builder.Services.AddHttpClient(
    "NodivraApi",
    client =>
    {
        var apiUrl =
            builder.Configuration["Api:BaseUrl"]

            ?? throw new InvalidOperationException(
                "Api:BaseUrl ontbreekt.");

        var uri =
            new Uri(apiUrl, UriKind.Absolute);

        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException(
                "Nodivra Agent vereist HTTPS.");
        }

        client.BaseAddress = uri;

        client.Timeout =
            TimeSpan.FromSeconds(10);
    })

    .ConfigurePrimaryHttpMessageHandler(
        () => new HttpClientHandler
        {
            AllowAutoRedirect = false
        });

// ==============================================
// AUTOMATIC AGENT STARTUP
// ==============================================

builder.Services.AddHostedService<Worker>();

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
