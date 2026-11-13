using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Shared;
using Nodivra.Api.Setup;



var builder = WebApplication.CreateBuilder(args);

// Database
var connectionString = builder.Configuration.GetConnectionString("NodivraDatabase");

//Guard
builder.Services.AddSingleton<SetupBootstrapGuard>();


if (!string.IsNullOrWhiteSpace(connectionString))
{
    builder.Services.AddDbContext<NodivraDbContext>(options =>
    {
        options.UseSqlServer(connectionString);
    });
}


// Add services to the container.

builder.Services.AddControllers();
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

var app = builder.Build();

//test DB

if (app.Environment.IsDevelopment() &&
    !string.IsNullOrWhiteSpace(connectionString))
{
    try
    {
        await using var scope =
            app.Services.CreateAsyncScope();

        var database = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var connected =
            await database.Database.CanConnectAsync();

        if (connected)
        {
            app.Logger.LogInformation(
                "NODIVRA database connection: SUCCESS");
        }
        else
        {
            app.Logger.LogWarning(
                "NODIVRA database connection: FAILED");
        }
    }
    catch (Exception ex)
    {
        app.Logger.LogError(
            ex,
            "NODIVRA database connection check failed");
    }
}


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
    (DeviceHeartbeat device, HttpContext context) =>
    {
        if (string.IsNullOrWhiteSpace(device.ComputerName))
        {
            return Results.BadRequest(
                "ComputerName is required.");
        }

        // Server bepaalt zelf wanneer data ontvangen is.
        var receivedAt = DateTimeOffset.UtcNow;

        device.TimestampUtc = receivedAt;
        device.FirstSeenUtc = receivedAt;

        // Het IP-adres dat de API als verbinding ziet.
        // Dit is niet altijd het publieke IP-adres.
        var remoteIp = context.Connection.RemoteIpAddress;

        if (remoteIp is not null && remoteIp.IsIPv4MappedToIPv6)
            remoteIp = remoteIp.MapToIPv4();

        device.ApiObservedIp = remoteIp?.ToString();

        devices.AddOrUpdate(
            device.ComputerName,
            device,
            (_, previous) =>
            {
                // Bij volgende heartbeats behouden we First Seen.
                device.FirstSeenUtc =
                    previous.FirstSeenUtc ?? receivedAt;

                return device;
            });

        return Results.Ok(new
        {
            Success = true,
            device.ComputerName,
            device.FirstSeenUtc,
            ReceivedAtUtc = receivedAt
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
