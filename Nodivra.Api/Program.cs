
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;
using Nodivra.Shared;
using Nodivra.Api.Setup;

var builder = WebApplication.CreateBuilder(args);

// ======================================================
// DEVELOPMENT DATABASE CONFIGURATION
// ======================================================

// Bestaande configuratie behouden.
// Thuis: SQL Express.
// Zakelijk: bestaande LocalDB-configuratie.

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

var configKey = "ConnectionStrings:NodivraDatabase";

var configSource =
    ((Microsoft.Extensions.Configuration.IConfigurationRoot)
        builder.Configuration)
    .Providers
    .Reverse()
    .FirstOrDefault(provider =>
        provider.TryGet(configKey, out _));

Console.WriteLine(
    $"NODIVRA SQL CONFIGURATIEBRON | {configSource}");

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
        $"Windows User: " +
        $"{System.Security.Principal.WindowsIdentity.GetCurrent().Name}");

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

builder.Services.AddSingleton<SetupBootstrapGuard>();

builder.Services.AddScoped<SetupDatabaseService>();

// ======================================================
// ROLES AND PERMISSIONS SERVICES
// ======================================================

// Centrale rechtencontrole voor toekomstige
// gebruikers, rollen en API-autorisatie.

builder.Services.AddScoped<NodivraPermissionChecker>();

// ======================================================
// API SERVICES
// ======================================================

builder.Services.AddControllers();

builder.Services.AddOpenApi();

// ======================================================
// SECURITY
// ======================================================

var configuredJwtKey =
    builder.Configuration["Security:ApiJwtSigningKey"];

if (string.IsNullOrWhiteSpace(configuredJwtKey))
{
    throw new InvalidOperationException(
        "NODIVRA API signing key is missing.");
}

var jwtKeyBytes =
    Convert.FromBase64String(configuredJwtKey);

if (jwtKeyBytes.Length < 32)
{
    throw new InvalidOperationException(
        "NODIVRA API signing key is too short.");
}

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = false;

        options.TokenValidationParameters =
            new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = "Nodivra.Web",

                ValidateAudience = true,
                ValidAudience = "Nodivra.Api",

                ValidateIssuerSigningKey = true,
                IssuerSigningKey =
                    new SymmetricSecurityKey(jwtKeyBytes),

                ValidateLifetime = true,
                RequireExpirationTime = true,

                ClockSkew = TimeSpan.FromSeconds(15)
            };
    });

builder.Services.AddNodivraPermissions();

//=======================================================
// users
//=======================================================
builder.Services.AddScoped<Nodivra.Infrastructure.Users.NodivraUserDirectoryRepository>();
builder.Services.AddScoped<Nodivra.Infrastructure.Users.NodivraUserMutationRepository>();
builder.Services.AddScoped<Nodivra.Infrastructure.Users.NodivraProfileRepository>();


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
// AUTOMATIC DATABASE SCHEMA UPGRADES
// ======================================================

// Bestaande databases worden bij elke API-start gecontroleerd.
// De upgrader voert alleen niet-uitgevoerde migraties uit.
// Bij een nieuwe lege database zonder dbo.Users wacht deze
// controle tot de basistabellen door de installer zijn gemaakt.

if (!string.IsNullOrWhiteSpace(connectionString))
{
    try
    {
        await using var schemaConnection =
            new Microsoft.Data.SqlClient.SqlConnection(
                connectionString);

        await schemaConnection.OpenAsync();

        await using var checkUsers =
            new Microsoft.Data.SqlClient.SqlCommand(
                """
                SELECT CASE
                    WHEN OBJECT_ID(N'dbo.Users', N'U') IS NOT NULL
                    THEN 1 ELSE 0
                END;
                """,
                schemaConnection);

        var usersTableExists = Convert.ToInt32(
            await checkUsers.ExecuteScalarAsync()) == 1;

        if (usersTableExists)
        {
            await NodivraSchemaUpgrader.ApplyAsync(
                schemaConnection);

            await NodivraProfileSchemaUpgrader.ApplyAsync(schemaConnection);

            app.Logger.LogInformation(
                "NODIVRA database schema upgrades completed.");
        }
        else
        {
            app.Logger.LogInformation(
                "NODIVRA database schema upgrade skipped: " +
                "dbo.Users does not exist yet.");
        }
    }
    catch (Exception ex)
    {
        app.Logger.LogError(
            ex,
            "NODIVRA automatic database schema upgrade failed.");
    }
}

// ======================================================
// DEVELOPMENT ENDPOINTS
// ======================================================

if (app.Environment.IsDevelopment())
{
    // OpenAPI
    app.MapOpenApi();

    // Bestaande database-webinstaller
    //
    // GET  /api/setup/status
    // POST /api/setup/initialize

    app.MapSetupEndpoints();
}

// ======================================================
// HTTP REQUEST PIPELINE
// ======================================================

app.UseHttpsRedirection();

// Eerst bepalen welk endpoint wordt aangeroepen.
app.UseRouting();

// Eerst JWT authenticatie, daarna autorisatie.
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

// ======================================================
// DEVICE STORAGE - SQL SERVER
// ======================================================

if (app.Environment.IsDevelopment())
{
    // JSON-instellingen zoals ASP.NET Core.

    var jsonOptions =
        new JsonSerializerOptions(JsonSerializerDefaults.Web);

    // Eén gedeelde lock voor toevoegen,
    // bijwerken en verwijderen van apparaten.

    var heartbeatWriteLock = new SemaphoreSlim(1, 1);

    // ==================================================
    // AGENT HEARTBEAT
    // POST /api/agents/heartbeat
    // ==================================================

    app.MapPost("/api/agents/heartbeat",
        async (
            DeviceHeartbeat device,
            HttpContext context,
            NodivraDbContext database,
            CancellationToken cancellationToken) =>
        {
            if (string.IsNullOrWhiteSpace(device.ComputerName))
            {
                return Results.BadRequest(
                    "ComputerName is required.");
            }

            var computerName =
                device.ComputerName.Trim();

            device.ComputerName = computerName;

            // API bepaalt zelf het ontvangsttijdstip.

            var receivedAt =
                DateTimeOffset.UtcNow;

            device.TimestampUtc = receivedAt;

            // IP-adres zoals de API dit waarneemt.

            var remoteIp =
                context.Connection.RemoteIpAddress;

            if (remoteIp is not null &&
                remoteIp.IsIPv4MappedToIPv6)
            {
                remoteIp = remoteIp.MapToIPv4();
            }

            device.ApiObservedIp =
                remoteIp?.ToString();

            await heartbeatWriteLock.WaitAsync(
                cancellationToken);

            try
            {
                // Controleer of het apparaat bestaat.

                var record = await database
                    .Set<DeviceRecord>()
                    .SingleOrDefaultAsync(
                        x => x.ComputerName == computerName,
                        cancellationToken);

                if (record is null)
                {
                    // ==================================
                    // NEW DEVICE
                    // ==================================

                    device.FirstSeenUtc = receivedAt;

                    record = new DeviceRecord
                    {
                        ComputerName = computerName,

                        FirstSeenUtc = receivedAt,

                        LastSeenUtc = receivedAt,

                        OperatingSystem =
                            device.OperatingSystem ?? "",

                        AgentVersion =
                            device.AgentVersion ?? "",

                        InventoryJson = "{}"
                    };

                    database.Set<DeviceRecord>()
                        .Add(record);
                }
                else
                {
                    // ==================================
                    // EXISTING DEVICE
                    // ==================================

                    // First Seen blijft behouden.

                    device.FirstSeenUtc =
                        record.FirstSeenUtc;

                    record.LastSeenUtc =
                        receivedAt;

                    record.OperatingSystem =
                        device.OperatingSystem ?? "";

                    record.AgentVersion =
                        device.AgentVersion ?? "";
                }

                // ======================================
                // SAVE COMPLETE INVENTORY
                // ======================================

                record.InventoryJson =
                    JsonSerializer.Serialize(
                        device,
                        jsonOptions);

                await database.SaveChangesAsync(
                    cancellationToken);

                return Results.Ok(new
                {
                    Success = true,

                    device.ComputerName,

                    device.FirstSeenUtc,

                    ReceivedAtUtc = receivedAt
                });
            }
            finally
            {
                heartbeatWriteLock.Release();
            }
        });

    // ==================================================
    // GET ALL DEVICES
    // GET /api/devices
    // ==================================================

    app.MapGet("/api/devices",
        async (
            NodivraDbContext database,
            CancellationToken cancellationToken) =>
        {
            var records = await database
                .Set<DeviceRecord>()
                .AsNoTracking()
                .OrderBy(x => x.ComputerName)
                .ToListAsync(cancellationToken);

            var devices = records
                .Select(RestoreDevice)
                .ToArray();

            return Results.Ok(devices);
        }).RequireAuthorization(
            "devices.view",
            "inventory.view",
            "eventlogs.view");

    // ==================================================
    // GET DEVICE DETAILS
    // GET /api/devices/{computerName}
    // ==================================================

    app.MapGet("/api/devices/{computerName}",
        async (
            string computerName,
            NodivraDbContext database,
            CancellationToken cancellationToken) =>
        {
            var record = await database
                .Set<DeviceRecord>()
                .AsNoTracking()
                .FirstOrDefaultAsync(
                    x => x.ComputerName == computerName,
                    cancellationToken);

            if (record is null)
            {
                return Results.NotFound();
            }

            var device =
                RestoreDevice(record);

            return Results.Ok(device);
        }).RequireAuthorization(
            "devices.view",
            "inventory.view",
            "eventlogs.view");

    // ==================================================
    // DELETE DEVICE FROM SQL SERVER
    // DELETE /api/devices/{computerName}
    // ==================================================

    app.MapDelete("/api/devices/{computerName}",
        async (
            string computerName,
            HttpContext context,
            NodivraDbContext database,
            CancellationToken cancellationToken) =>
        {
            // Bestaande lokale beperking behouden
            // naast de nieuwe gebruikersautorisatie.

            var remoteIp =
                context.Connection.RemoteIpAddress;

            if (remoteIp?.IsIPv4MappedToIPv6 == true)
            {
                remoteIp = remoteIp.MapToIPv4();
            }

            if (remoteIp is null ||
                !System.Net.IPAddress.IsLoopback(remoteIp))
            {
                return Results.StatusCode(403);
            }

            // Dezelfde lock als bij de heartbeat.
            // Hierdoor kunnen een DELETE en heartbeat
            // niet tegelijk schrijven in deze API.

            await heartbeatWriteLock.WaitAsync(
                cancellationToken);

            try
            {
                var deleted = await database
                    .Set<DeviceRecord>()
                    .Where(d =>
                        d.ComputerName == computerName)
                    .ExecuteDeleteAsync(
                        cancellationToken);

                if (deleted == 0)
                {
                    return Results.NotFound();
                }

                return Results.NoContent();
            }
            finally
            {
                heartbeatWriteLock.Release();
            }
        }).RequireAuthorization("devices.delete");

    // ==================================================
    // RESTORE INVENTORY FROM SQL JSON
    // ==================================================

    DeviceHeartbeat RestoreDevice(
        DeviceRecord record)
    {
        var device =
            JsonSerializer.Deserialize<DeviceHeartbeat>(
                record.InventoryJson,
                jsonOptions);

        if (device is null)
        {
            throw new JsonException(
                $"Invalid inventory for device {record.Id}");
        }

        // SQL Server is leidend.

        device.ComputerName =
            record.ComputerName;

        device.FirstSeenUtc =
            record.FirstSeenUtc;

        device.TimestampUtc =
            record.LastSeenUtc;

        device.OperatingSystem =
            record.OperatingSystem;

        device.AgentVersion =
            record.AgentVersion;

        return device;
    }
}

// ======================================================
// INITIALIZE NODIVRA ROLES AND PERMISSIONS
// ======================================================

// De database-webinstaller en apparaatgegevens
// blijven volledig behouden.
//
// Deze initialisatie maakt de drie standaardrollen
// en de bijbehorende permissies aan.
//
// De seeder mag pas draaien wanneer alle benodigde
// EF Core-migraties zijn uitgevoerd.

if (app.Environment.IsDevelopment() &&
    !string.IsNullOrWhiteSpace(connectionString))
{
    try
    {
        await using var scope =
            app.Services.CreateAsyncScope();

        var database = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var pendingMigrations =
            await database.Database
                .GetPendingMigrationsAsync();

        if (pendingMigrations.Any())
        {
            app.Logger.LogWarning(
                "NODIVRA security initialization skipped: " +
                "database migrations are pending.");
        }
        else
        {
            await NodivraSecuritySeeder.SeedAsync(
                database);

            app.Logger.LogInformation(
                "NODIVRA roles and permissions initialized.");
        }
    }
    catch (Exception ex)
    {
        // Een fout in de nieuwe rollenmodule
        // mag de bestaande API en webinstaller
        // niet volledig blokkeren.

        app.Logger.LogError(
            ex,
            "NODIVRA security initialization failed.");
    }
}

// ======================================================
// START NODIVRA API
// ======================================================

app.Run();
