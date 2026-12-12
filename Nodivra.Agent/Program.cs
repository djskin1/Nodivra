using Nodivra.Agent;

var builder = Host.CreateApplicationBuilder(args);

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

await builder.Build().RunAsync();