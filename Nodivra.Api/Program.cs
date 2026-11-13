using System.Collections.Concurrent;
using Nodivra.Shared;


var builder = WebApplication.CreateBuilder(args);

// Add services to the container.

builder.Services.AddControllers();
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();

app.UseAuthorization();

app.MapControllers();


if (app.Environment.IsDevelopment())
{
    // Tijdelijke opslag voor onze eerste lokale test.
    var devices = new ConcurrentDictionary<
        string, DeviceHeartbeat>(
        StringComparer.OrdinalIgnoreCase);

    // Ontvang gegevens van een agent.
    app.MapPost("/api/agents/heartbeat",
        (DeviceHeartbeat device) =>
        {
            if (string.IsNullOrWhiteSpace(device.ComputerName))
                return Results.BadRequest("Computernaam ontbreekt.");

            devices[device.ComputerName] = device;

            return Results.Ok(new
            {
                Success = true,
                ComputerName = device.ComputerName
            });
        });

    // Vraag alle geregistreerde apparaten op.
    app.MapGet("/api/devices",
        () => Results.Ok(devices.Values.ToArray()));


    app.MapGet("/api/devices/{computerName}",
        (string computerName) =>
        {
            if (devices.TryGetValue(computerName, out var device))
                return Results.Ok(device);

            return Results.NotFound();
        });

}


app.Run();
