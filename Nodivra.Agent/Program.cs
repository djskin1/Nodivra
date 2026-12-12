using Nodivra.Agent;

var enrollmentMode = args.Contains("--enroll");

var builder = Host.CreateApplicationBuilder(
    args.Where(a => a != "--enroll").ToArray());

// ==============================================
// NODIVRA API CONNECTION
// ==============================================

builder.Services.AddHttpClient("NodivraApi", client =>
{
    var apiUrl = builder.Configuration["Api:BaseUrl"]
        ?? throw new InvalidOperationException(
            "Api:BaseUrl ontbreekt.");

    var uri = new Uri(apiUrl, UriKind.Absolute);

    if (uri.Scheme != Uri.UriSchemeHttps)
    {
        throw new InvalidOperationException(
            "Nodivra Agent vereist HTTPS.");
    }

    client.BaseAddress = uri;
    client.Timeout = TimeSpan.FromSeconds(10);
}).ConfigurePrimaryHttpMessageHandler(() =>
    new HttpClientHandler
    {
        AllowAutoRedirect = false
    });

// ==============================================
// AUTOMATIC AGENT STARTUP
// ==============================================

builder.Services.AddHostedService<Worker>();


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
            host.Services.GetRequiredService<IHttpClientFactory>(),
            host.Services.GetRequiredService<IConfiguration>(),
            token);

        Environment.ExitCode = 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine(
            $"NODIVRA installation failed: {ex.GetType().Name}");

        Environment.ExitCode = 1;
    }

    return;
}

await builder.Build().RunAsync();
