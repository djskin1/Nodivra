
using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Shared;
using Nodivra.Api.Setup;

var builder = WebApplication.CreateBuilder(args);

// ======================================================
// DEVELOPMENT DATABASE CONFIGURATION
// ======================================================

// Tijdelijke configuratie voor de thuiscomputer.
// Alleen actief op DJSKIN-PC in Development.
// De zakelijke computer behoudt zijn eigen instellingen.

if (builder.Environment.IsDevelopment() &&
    Environment.MachineName.Equals(
        "DJSKIN-PC",
        StringComparison.OrdinalIgnoreCase))
{
    builder.Configuration[
        "ConnectionStrings:NodivraDatabase"] =
        @"Server=DJSKIN-PC\SQLEXPRESS;Database=Nodivra;Integrated Security=True;TrustServerCertificate=True;";
}

// ======================================================
// DATABASE CONFIGURATION
// ======================================================

var connectionString =
    builder.Configuration.GetConnectionString("NodivraDatabase");

// Tijdelijke controle van de SQL-verbinding
if (!string.IsNullOrWhiteSpace(connectionString))
{
    var sql =
        new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(
            connectionString);

    Console.WriteLine(
        $"NODIVRA SQL CHECK | " +
        $"Server: {sql.DataSource} | " +
        $"Database: {sql.InitialCatalog} | " +
        $"Windows Auth: {sql.IntegratedSecurity} | " +
        $"Windows User: {System.Security.Principal.WindowsIdentity.GetCurrent().Name}");

    // Bestaande Entity Framework-configuratie
    builder.Services.AddDbContext<NodivraDbContext>(options =>
    {
        options.UseSqlServer(connectionString);
    });
}
else
{
    Console.WriteLine(
        "NODIVRA SQL CHECK | Connectionstring ontbreekt");
}

// ======================================================
// SETUP / WEBINSTALLER SERVICES
// ======================================================

// Beveiliging van de eerste installatie
builder.Services.AddSingleton<SetupBootstrapGuard>();

// Databaseverbinding en installatiestatus
builder.Services.AddScoped<SetupDatabaseService>();

// ======================================================
// API SERVICES
// ======================================================

builder.Services.AddControllers();

builder.Services.AddOpenApi();

// ======================================================
// BUILD APPLICATION
// ======================================================

var app = builder.Build();

// ======================================================
// DATABASE CONNECTION TEST
// ======================================================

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

// ======================================================
// DEVELOPMENT ENDPOINTS
// ======================================================

if (app.Environment.IsDevelopment())
{
    // OpenAPI
    app.MapOpenApi();

    // Webinstaller / Setup endpoints
    //
    // Deze endpoints blijven bereikbaar wanneer
    // de databaseverbinding nog niet werkt.
    //
    // GET  /api/setup/status
    // POST /api/setup/initialize

    app.MapSetupEndpoints();
}

// ======================================================
// HTTP REQUEST PIPELINE
// ======================================================

app.UseHttpsRedirection();

app.UseAuthorization();

app.MapControllers();

// ======================================================
// TEMPORARY DEVICE STORAGE - DEVELOPMENT ONLY
// ======================================================

if (app.Environment.IsDevelopment())
{
    // Tijdelijke opslag voor de lokale ontwikkeling.
    // Wordt later vervangen door SQL Server-opslag.

    var devices = new ConcurrentDictionary<
        string, DeviceHeartbeat>(
        StringComparer.OrdinalIgnoreCase);

    // ==================================================
    // AGENT HEARTBEAT
    // ==================================================

    app.MapPost("/api/agents/heartbeat",
        (DeviceHeartbeat device, HttpContext context) =>
        {
            if (string.IsNullOrWhiteSpace(device.ComputerName))
            {
                return Results.BadRequest(
                    "ComputerName is required.");
            }

            // Server bepaalt zelf het ontvangsttijdstip.
            var receivedAt = DateTimeOffset.UtcNow;

            device.TimestampUtc = receivedAt;
            device.FirstSeenUtc = receivedAt;

            // IP-adres dat door de API wordt waargenomen.
            var remoteIp = context.Connection.RemoteIpAddress;

            if (remoteIp is not null &&
                remoteIp.IsIPv4MappedToIPv6)
            {
                remoteIp = remoteIp.MapToIPv4();
            }

            device.ApiObservedIp = remoteIp?.ToString();

            // Bestaand apparaat bijwerken of toevoegen.
            devices.AddOrUpdate(
                device.ComputerName,
                device,
                (_, previous) =>
                {
                    // First Seen behouden bij volgende heartbeats.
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

    // ==================================================
    // GET ALL DEVICES
    // ==================================================

    app.MapGet("/api/devices",
        () =>
        {
            return Results.Ok(devices.Values.ToArray());
        });

    // ==================================================
    // GET DEVICE DETAILS
    // ==================================================

    app.MapGet("/api/devices/{computerName}",
        (string computerName) =>
        {
            if (devices.TryGetValue(
                computerName,
                out var device))
            {
                return Results.Ok(device);
            }

            return Results.NotFound();
        });
}

// ======================================================
// START NODIVRA API
// ======================================================

app.Run();
