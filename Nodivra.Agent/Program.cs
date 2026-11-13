
using Nodivra.Agent;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddHttpClient("NodivraApi", client =>
{
    var apiUrl = builder.Configuration["Api:BaseUrl"]
        ?? throw new InvalidOperationException(
            "Api:BaseUrl ontbreekt in appsettings.json");

    client.BaseAddress = new Uri(apiUrl);
    client.Timeout = TimeSpan.FromSeconds(10);
});

builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
