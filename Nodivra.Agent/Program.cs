using System.Text;
using Nodivra.Agent;

// ==============================================
// AGENT PROVISIONING
// ==============================================

if (args.Contains(
    "--provision",
    StringComparer.OrdinalIgnoreCase))
{
    Console.Write("Voer de agentsleutel in: ");

    var input = new StringBuilder();

    while (true)
    {
        var key = Console.ReadKey(intercept: true);

        if (key.Key == ConsoleKey.Enter)
        {
            break;
        }

        if (key.Key == ConsoleKey.Backspace)
        {
            if (input.Length > 0)
            {
                input.Length--;
            }

            continue;
        }

        if (!char.IsControl(key.KeyChar) &&
            input.Length < 128)
        {
            input.Append(key.KeyChar);
        }
    }

    Console.WriteLine();

    AgentTokenStore.Provision(input.ToString());

    Console.WriteLine(
        "Nodivra Agent-sleutel is veilig opgeslagen.");

    return;
}

// ==============================================
// NORMAL AGENT STARTUP
// ==============================================

var builder = Host.CreateApplicationBuilder(args);

// De agentsleutel wordt NIET meer hier geladen.
//
// De Worker controleert zelf of registratie
// aanwezig is en blijft draaien als dat
// nog niet het geval is.

builder.Services.AddHttpClient("NodivraApi", client =>
{
    var apiUrl =
        builder.Configuration["Api:BaseUrl"]
        ?? throw new InvalidOperationException(
            "Api:BaseUrl ontbreekt in de configuratie.");

    var uri = new Uri(apiUrl);

    if (uri.Scheme != Uri.UriSchemeHttps)
    {
        throw new InvalidOperationException(
            "Nodivra Agent vereist HTTPS.");
    }

    client.BaseAddress = uri;
    client.Timeout = TimeSpan.FromSeconds(10);
});

// Start de agent ook zonder geregistreerde sleutel.
builder.Services.AddHostedService<Worker>();

var host = builder.Build();

host.Run();