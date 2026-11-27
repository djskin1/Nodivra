using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Nodivra.Api.Security;
using Nodivra.Api.Setup;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;
using Nodivra.Shared;

var builder = WebApplication.CreateBuilder(args);

// ======================================================
// DATABASE CONFIGURATION (bestaande omgeving)
// ======================================================

if (builder.Environment.IsDevelopment() &&
    Environment.MachineName.Equals(
        "DJSKIN-PC", StringComparison.OrdinalIgnoreCase))
{
    builder.Configuration["ConnectionStrings:NodivraDatabase"] =
        @"Server=DJSKIN-PC\SQLEXPRESS;Database=Nodivra;Integrated Security=True;TrustServerCertificate=True;";
}

var connectionString =
    builder.Configuration.GetConnectionString("NodivraDatabase");

var configKey = "ConnectionStrings:NodivraDatabase";

var configSource =
    ((IConfigurationRoot)builder.Configuration).Providers
    .Reverse()
    .FirstOrDefault(provider => provider.TryGet(configKey, out _));

Console.WriteLine($"NODIVRA SQL CONFIGURATIEBRON | {configSource}");

if (!string.IsNullOrWhiteSpace(connectionString))
{
    var sql = new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(
        connectionString);

    Console.WriteLine(
        "NODIVRA SQL CHECK | " +
        $"Server: {sql.DataSource} | " +
        $"Database: {sql.InitialCatalog} | " +
        $"Windows Auth: {sql.IntegratedSecurity} | " +
        $"Windows User: {System.Security.Principal.WindowsIdentity.GetCurrent().Name}");

    builder.Services.AddDbContext<NodivraDbContext>(
        options => options.UseSqlServer(connectionString));
}
else
{
    Console.WriteLine("NODIVRA SQL CHECK | Connectionstring ontbreekt");
}

// ======================================================
// BESTAANDE SERVICES
// ======================================================

builder.Services.AddSingleton<SetupBootstrapGuard>();
builder.Services.AddScoped<SetupDatabaseService>();
builder.Services.AddScoped<NodivraPermissionChecker>();
builder.Services.AddControllers();
builder.Services.AddOpenApi();

builder.Services.AddScoped<
    Nodivra.Infrastructure.Users.NodivraUserDirectoryRepository>();
builder.Services.AddScoped<
    Nodivra.Infrastructure.Users.NodivraUserMutationRepository>();
builder.Services.AddScoped<
    Nodivra.Infrastructure.Users.NodivraProfileRepository>();

// ======================================================
// AUTHENTICATIE: GEBRUIKERS (JWT) EN AGENTS (EIGEN TOKEN)
// ======================================================

var configuredJwtKey = builder.Configuration["Security:ApiJwtSigningKey"];

if (string.IsNullOrWhiteSpace(configuredJwtKey))
{
    throw new InvalidOperationException(
        "NODIVRA API signing key is missing.");
}

var jwtKeyBytes = Convert.FromBase64String(configuredJwtKey);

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

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = "Nodivra.Web",
            ValidateAudience = true,
            ValidAudience = "Nodivra.Api",
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(jwtKeyBytes),
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(15)
        };

        // Een bestaand JWT is niet genoeg als het account
        // ondertussen is geblokkeerd of geen rol meer heeft.
        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = async context =>
            {
                var subject = context.Principal?
                    .FindFirst("sub")?.Value;

                if (!Guid.TryParse(subject, out var userId) ||
                    userId == Guid.Empty)
                {
                    context.Fail("Invalid user identity.");
                    return;
                }

                var db = context.HttpContext.RequestServices
                    .GetRequiredService<NodivraDbContext>();

                var active = await db.Users.AsNoTracking().AnyAsync(
                    u => u.Id == userId && u.IsActive,
                    context.HttpContext.RequestAborted);

                var hasRole = await db.UserRoles.AsNoTracking().AnyAsync(
                    ur => ur.UserId == userId,
                    context.HttpContext.RequestAborted);

                if (!active || !hasRole)
                {
                    context.Fail("User account is not active.");
                }
            }
        };
    })
    .AddScheme<
        AuthenticationSchemeOptions,
        NodivraAgentAuthenticationHandler>(
            NodivraAgentAuthenticationHandler.SchemeName,
            _ => { });

// Bestaande rollen/permissies (Administrator, Technician, Auditor)
builder.Services.AddNodivraPermissions();

builder.Services.Configure<AuthorizationOptions>(options =>
{
    // Nieuwe, niet expliciet vrijgegeven endpoints zijn standaard
    // alleen toegankelijk met een geldige gebruikers-JWT.
    options.FallbackPolicy = new AuthorizationPolicyBuilder(
        JwtBearerDefaults.AuthenticationScheme)
        .RequireAuthenticatedUser()
        .Build();

    // De agent gebruikt uitsluitend de eigen authenticatiemethode.
    options.AddPolicy("agent.heartbeat", policy =>
    {
        policy.AddAuthenticationSchemes(
            NodivraAgentAuthenticationHandler.SchemeName);
        policy.RequireAuthenticatedUser();
    });
});

var app = builder.Build();


// ======================================================
// DATABASE CONNECTION TEST
// ======================================================

if (app.Environment.IsDevelopment() &&
    !string.IsNullOrWhiteSpace(connectionString))
{
    try
    {
        await using var scope = app.Services.CreateAsyncScope();
        var database = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        if (await database.Database.CanConnectAsync())
        {
            app.Logger.LogInformation("NODIVRA database connection: SUCCESS");
        }
        else
        {
            app.Logger.LogWarning("NODIVRA database connection: FAILED");
        }
    }
    catch (Exception ex)
    {
        app.Logger.LogError(ex,
            "NODIVRA database connection check failed");
    }
}

// ======================================================
// BESTAANDE DATABASE SCHEMA-UPGRADES
// ======================================================

if (!string.IsNullOrWhiteSpace(connectionString))
{
    try
    {
        await using var schemaConnection =
            new Microsoft.Data.SqlClient.SqlConnection(connectionString);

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
            await NodivraSchemaUpgrader.ApplyAsync(schemaConnection);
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
        app.Logger.LogCritical(ex,
            "NODIVRA schema upgrade failed; startup stopped.");
        throw;
    }
}

// ======================================================
// DEVELOPMENT: OPENAPI EN BESTAANDE SETUP-ROUTES
// ======================================================

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi().AllowAnonymous();
    // SetupEndpoints.MapSetupEndpoints moet zelf een
    // MapGroup("/api/setup").AllowAnonymous() gebruiken.
    // Loopback + bootstrap-token blijven verplicht.
    app.MapSetupEndpoints();
}

// ======================================================
// HTTP PIPELINE
// ======================================================

app.UseHttpsRedirection();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

// ======================================================
// DEVICE ENDPOINTS (OOK IN PRODUCTION)
// ======================================================

var jsonOptions = new JsonSerializerOptions(JsonSerializerDefaults.Web);
var heartbeatWriteLock = new SemaphoreSlim(1, 1);

// ======================================================
// AGENT HEARTBEAT - ALLEEN GEVERIFIEERDE AGENT
// ======================================================

app.MapPost("/api/agents/heartbeat",
    async (
        DeviceHeartbeat device,
        HttpContext context,
        NodivraDbContext database,
        CancellationToken cancellationToken) =>
    {
    var agentIdText = context.User.FindFirst("agent_id")?.Value;

    if (!Guid.TryParse(agentIdText, out var agentId) ||
        agentId == Guid.Empty)
    {
        return Results.Unauthorized();
    }

    if (string.IsNullOrWhiteSpace(device.ComputerName) ||
        device.ComputerName.Trim().Length > 255)
    {
        return Results.BadRequest("Invalid ComputerName.");
    }

    var computerName = device.ComputerName.Trim();
    device.ComputerName = computerName;

    var receivedAt = DateTimeOffset.UtcNow;
    device.TimestampUtc = receivedAt;

    var remoteIp = context.Connection.RemoteIpAddress;
    if (remoteIp?.IsIPv4MappedToIPv6 == true)
    {
        remoteIp = remoteIp.MapToIPv4();
    }

    device.ApiObservedIp = remoteIp?.ToString();

    await heartbeatWriteLock.WaitAsync(cancellationToken);

    try
    {
        // Agent-ID, NIET IP-adres of computernaam, is leidend.
        var record = await database.Devices
            .SingleOrDefaultAsync(
                x => x.AgentId == agentId,
                cancellationToken);

        if (record is null)
        {
            // Nooit automatisch een oud apparaatrecord claimen
            // op basis van alleen de computernaam.
            // Bestaand apparaat? Eerst expliciet koppelen.
            var nameExists = await database.Devices
                .AsNoTracking()
                .AnyAsync(x => x.ComputerName == computerName,
                    cancellationToken);

            if (nameExists)
            {
                return Results.Conflict(new
                {
                    Code = "DeviceEnrollmentRequired"
                });
            }

            device.FirstSeenUtc = receivedAt;

            record = new DeviceRecord
            {
                AgentId = agentId,
                ComputerName = computerName,
                FirstSeenUtc = receivedAt,
                LastSeenUtc = receivedAt,
                OperatingSystem = device.OperatingSystem ?? "",
                AgentVersion = device.AgentVersion ?? "",
                InventoryJson = "{}"
            };

                database.Devices.Add(record);
            }
            else
            {
                // Een naamswijziging verandert de agent-ID niet.
                if (!string.Equals(record.ComputerName,
                        computerName,
                        StringComparison.OrdinalIgnoreCase))
                {
                    var nameInUse = await database.Devices
                        .AsNoTracking()
                        .AnyAsync(x =>
                            x.Id != record.Id &&
                            x.ComputerName == computerName,
                            cancellationToken);

                    if (nameInUse)
                    {
                        return Results.Conflict(new
                        {
                            Code = "ComputerNameAlreadyUsed"
                        });
                    }

                    record.ComputerName = computerName;
                }

                device.FirstSeenUtc = record.FirstSeenUtc;
                record.LastSeenUtc = receivedAt;
                record.OperatingSystem = device.OperatingSystem ?? "";
                record.AgentVersion = device.AgentVersion ?? "";
            }

            record.InventoryJson = JsonSerializer.Serialize(
                device,
                jsonOptions);

            await database.SaveChangesAsync(cancellationToken);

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
    })
    .RequireAuthorization("agent.heartbeat");

// ======================================================
// GET ALL DEVICES - GEBRUIKERSPERMISSIES
// ======================================================

app.MapGet("/api/devices",
    async (
        NodivraDbContext database,
        CancellationToken cancellationToken) =>
    {
        var records = await database.Devices
            .AsNoTracking()
            .OrderBy(x => x.ComputerName)
            .ToListAsync(cancellationToken);

        return Results.Ok(records.Select(RestoreDevice).ToArray());
    })
    .RequireAuthorization(
        "devices.view", "inventory.view", "eventlogs.view");

// ======================================================
// GET DEVICE DETAILS - GEBRUIKERSPERMISSIES
// ======================================================

app.MapGet("/api/devices/{computerName}",
    async (
        string computerName,
        NodivraDbContext database,
        CancellationToken cancellationToken) =>
    {
        var record = await database.Devices
            .AsNoTracking()
            .FirstOrDefaultAsync(
                x => x.ComputerName == computerName,
                cancellationToken);

        if (record is null)
        {
            return Results.NotFound();
        }

        return Results.Ok(RestoreDevice(record));
    })
    .RequireAuthorization(
        "devices.view", "inventory.view", "eventlogs.view");

// ======================================================
// DELETE DEVICE - BESTAANDE LOOPBACK-BEPERKING BEHOUDEN
// ======================================================

app.MapDelete("/api/devices/{computerName}",
    async (
        string computerName,
        HttpContext context,
        NodivraDbContext database,
        CancellationToken cancellationToken) =>
    {
        var remoteIp = context.Connection.RemoteIpAddress;

        if (remoteIp?.IsIPv4MappedToIPv6 == true)
        {
            remoteIp = remoteIp.MapToIPv4();
        }

        if (remoteIp is null ||
            !System.Net.IPAddress.IsLoopback(remoteIp))
        {
            return Results.StatusCode(403);
        }

        await heartbeatWriteLock.WaitAsync(cancellationToken);

        try
        {
            var deleted = await database.Devices
                .Where(x => x.ComputerName == computerName)
                .ExecuteDeleteAsync(cancellationToken);

            return deleted == 0
                ? Results.NotFound()
                : Results.NoContent();
        }
        finally
        {
            heartbeatWriteLock.Release();
        }
    })
    .RequireAuthorization("devices.delete");

// ======================================================
// BESTAANDE DEVICEHEARTBEAT DATA TERUGLEZEN
// ======================================================

DeviceHeartbeat RestoreDevice(DeviceRecord record)
{
    var device = JsonSerializer.Deserialize<DeviceHeartbeat>(
        record.InventoryJson, jsonOptions);

    if (device is null)
    {
        throw new JsonException(
            $"Invalid inventory for device {record.Id}");
    }

    device.ComputerName = record.ComputerName;
    device.FirstSeenUtc = record.FirstSeenUtc;
    device.TimestampUtc = record.LastSeenUtc;
    device.OperatingSystem = record.OperatingSystem;
    device.AgentVersion = record.AgentVersion;

    return device;
}

// ======================================================
// BESTAANDE ROLES / PERMISSIONS SEEDER
// ======================================================

if (app.Environment.IsDevelopment() &&
    !string.IsNullOrWhiteSpace(connectionString))
{
    try
    {
        await using var scope = app.Services.CreateAsyncScope();
        var database = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var pendingMigrations =
            await database.Database.GetPendingMigrationsAsync();

        if (pendingMigrations.Any())
        {
            app.Logger.LogWarning(
                "NODIVRA security initialization skipped: " +
                "database migrations are pending.");
        }
        else
        {
            await NodivraSecuritySeeder.SeedAsync(database);
            app.Logger.LogInformation(
                "NODIVRA roles and permissions initialized.");
        }
    }
    catch (Exception ex)
    {
        app.Logger.LogError(ex,
            "NODIVRA security initialization failed.");
    }
}

app.Run();
