using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Nodivra.Api.Security;
using Nodivra.Api.Setup;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;
using Nodivra.Shared;
using System.ComponentModel;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);

// ======================================================
// DATABASE CONFIGURATION
// ======================================================

if (builder.Environment.IsDevelopment() &&
    Environment.MachineName.Equals(
        "DJSKIN-PC",
        StringComparison.OrdinalIgnoreCase))
{
    builder.Configuration["ConnectionStrings:NodivraDatabase"] =
        @"Server=DJSKIN-PC\SQLEXPRESS;Database=Nodivra;Integrated Security=True;TrustServerCertificate=True;";
}

var connectionString =
    builder.Configuration.GetConnectionString(
        "NodivraDatabase");

var configKey = "ConnectionStrings:NodivraDatabase";

var configSource =
    ((IConfigurationRoot)builder.Configuration)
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
        "NODIVRA SQL CHECK | " +
        $"Server: {sql.DataSource} | " +
        $"Database: {sql.InitialCatalog} | " +
        $"Windows Auth: {sql.IntegratedSecurity} | " +
        $"Windows User: " +
        System.Security.Principal.WindowsIdentity
            .GetCurrent().Name);

    builder.Services.AddDbContext<NodivraDbContext>(
        options => options.UseSqlServer(connectionString));
}
else
{
    Console.WriteLine(
        "NODIVRA SQL CHECK | Connectionstring ontbreekt");
}

// ======================================================
// EXISTING NODIVRA SERVICES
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
// USER AUTHENTICATION - JWT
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

// ======================================================
// AUTHENTICATION
// ======================================================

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

        // Verify that JWT owner is still active.
        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = async context =>
            {
                var subject = context.Principal?
                    .FindFirst("sub")?.Value;

                if (!Guid.TryParse(
                        subject,
                        out var userId) ||
                    userId == Guid.Empty)
                {
                    context.Fail("Invalid user identity.");
                    return;
                }

                var db = context.HttpContext.RequestServices
                    .GetRequiredService<NodivraDbContext>();

                var active = await db.Users
                    .AsNoTracking()
                    .AnyAsync(
                        x => x.Id == userId && x.IsActive,
                        context.HttpContext.RequestAborted);

                var hasRole = await db.UserRoles
                    .AsNoTracking()
                    .AnyAsync(
                        x => x.UserId == userId,
                        context.HttpContext.RequestAborted);

                if (!active || !hasRole)
                {
                    context.Fail(
                        "User account is not active.");
                }
            }
        };
    })

    // Separate agent authentication scheme.
    .AddScheme<
        AuthenticationSchemeOptions,
        NodivraAgentAuthenticationHandler>(
            NodivraAgentAuthenticationHandler.SchemeName,
            _ => { });

// ======================================================
// EXISTING ROLES AND PERMISSIONS
// ======================================================

builder.Services.AddNodivraPermissions();

// ======================================================
// API AUTHORIZATION
// ======================================================

builder.Services.Configure<AuthorizationOptions>(options =>
{
    // New endpoints require JWT by default.
    options.FallbackPolicy =
        new AuthorizationPolicyBuilder(
            JwtBearerDefaults.AuthenticationScheme)
        .RequireAuthenticatedUser()
        .Build();

    // Agent may only use endpoints with this policy.
    options.AddPolicy(
        "agent.heartbeat",
        policy =>
        {
            policy.AddAuthenticationSchemes(
                NodivraAgentAuthenticationHandler.SchemeName);

            policy.RequireAuthenticatedUser();
        });
});

// ======================================================
// Security adit
// ======================================================
builder.Services.AddScoped<Nodivra.Infrastructure.Security.NodivraAuditService>();

// ==============================================
// OPTIONAL MICROSOFT 365 CONNECTION
// ==============================================

// Encrypts the stored client secret.
// Configure persistent protected keys for production.
builder.Services
    .AddDataProtection()
    .SetApplicationName("Nodivra.Api");

builder.Services.AddScoped<
    Nodivra.Api.Services.NodivraM365SettingsService>();

builder.Services
    .AddHttpClient<
        Nodivra.Api.Services.NodivraM365DirectoryService>(
        client =>
        {
            client.Timeout = TimeSpan.FromSeconds(90);
        })
    .ConfigurePrimaryHttpMessageHandler(() =>
        new HttpClientHandler
        {
            AllowAutoRedirect = false
        });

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

        if (await database.Database.CanConnectAsync())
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
// EXISTING DATABASE SCHEMA UPGRADES
// ======================================================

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
                    WHEN OBJECT_ID(N'dbo.Users', N'U')
                        IS NOT NULL
                    THEN 1 ELSE 0
                END;
                """,
                schemaConnection);

        var usersTableExists =
            Convert.ToInt32(
                await checkUsers.ExecuteScalarAsync()) == 1;

        if (usersTableExists)
        {
            await NodivraSchemaUpgrader.ApplyAsync(
                schemaConnection);

            await NodivraProfileSchemaUpgrader.ApplyAsync(
                schemaConnection);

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
        app.Logger.LogCritical(
            ex,
            "NODIVRA schema upgrade failed; startup stopped.");

        throw;
    }
}

// ======================================================
// DEVELOPMENT OPENAPI / DATABASE SETUP
// ======================================================

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi().AllowAnonymous();

    // Existing setup requires loopback
    // and bootstrap token.
    app.MapSetupEndpoints();
}

// ======================================================
// HTTP REQUEST PIPELINE
// ======================================================

app.UseHttpsRedirection();

app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

// ======================================================
// DEVICE STORAGE
// ======================================================

var jsonOptions =
    new JsonSerializerOptions(JsonSerializerDefaults.Web);

var heartbeatWriteLock =
    new SemaphoreSlim(1, 1);

// ======================================================
// SECURED AGENT HEARTBEAT
// POST /api/agents/heartbeat
// ======================================================

app.MapPost(
    "/api/agents/heartbeat",
    async (
        DeviceHeartbeat device,
        HttpContext context,
        NodivraDbContext database,
        CancellationToken cancellationToken) =>
    {
        if (string.IsNullOrWhiteSpace(device.ComputerName) ||
            device.ComputerName.Trim().Length > 255)
        {
            return Results.BadRequest(
                "Invalid ComputerName.");
        }

        var computerName =
            device.ComputerName.Trim();

        device.ComputerName = computerName;

        // Server determines when data was received.
        var receivedAt = DateTimeOffset.UtcNow;

        device.TimestampUtc = receivedAt;

        // IP may change between home and office.
        var remoteIp =
            context.Connection.RemoteIpAddress;

        if (remoteIp?.IsIPv4MappedToIPv6 == true)
        {
            remoteIp = remoteIp.MapToIPv4();
        }

        device.ApiObservedIp = remoteIp?.ToString();

        await heartbeatWriteLock.WaitAsync(
            cancellationToken);

        try
        {
            // ==========================================
            // EXISTING DEVICE LOOKUP
            // ==========================================

            // Automatic device recognition.
            // No manual registration required.

            var record = await database.Devices
                .SingleOrDefaultAsync(
                    x => x.ComputerName == computerName,
                    cancellationToken);

            if (record is null)
            {
                // ======================================
                // NEW DEVICE
                // ======================================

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

                database.Devices.Add(record);
            }
            else
            {
                // ======================================
                // EXISTING DEVICE
                // ======================================

                device.FirstSeenUtc =
                    record.FirstSeenUtc;

                record.LastSeenUtc = receivedAt;

                record.OperatingSystem =
                    device.OperatingSystem ?? "";

                record.AgentVersion =
                    device.AgentVersion ?? "";
            }

            // ==========================================
            // SAVE COMPLETE INVENTORY
            // ==========================================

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
    })
    .RequireAuthorization("agent.heartbeat");

// ======================================================
// GET ALL DEVICES
// GET /api/devices
// ======================================================

app.MapGet(
    "/api/devices",
    async (
        NodivraDbContext database,
        CancellationToken cancellationToken) =>
    {
        var records = await database.Devices
            .AsNoTracking()
            .OrderBy(x => x.ComputerName)
            .ToListAsync(cancellationToken);

        return Results.Ok(
            records
                .Select(RestoreDevice)
                .ToArray());
    })
    .RequireAuthorization(
        "devices.view",
        "inventory.view",
        "eventlogs.view");

// ======================================================
// GET DEVICE DETAILS
// GET /api/devices/{computerName}
// ======================================================

app.MapGet(
    "/api/devices/{computerName}",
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

        return Results.Ok(
            RestoreDevice(record));
    })
    .RequireAuthorization(
        "devices.view",
        "inventory.view",
        "eventlogs.view");

// ======================================================
// DELETE DEVICE
// DELETE /api/devices/{computerName}
// ======================================================

app.MapDelete(
    "/api/devices/{computerName}",
    async (
        string computerName,
        HttpContext context,
        NodivraDbContext database,
        CancellationToken cancellationToken) =>
    {
        // Existing local restriction retained.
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

        await heartbeatWriteLock.WaitAsync(
            cancellationToken);

        try
        {
            var deleted = await database.Devices
                .Where(x =>
                    x.ComputerName == computerName)
                .ExecuteDeleteAsync(
                    cancellationToken);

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
// APP Versioning
// ======================================================

app.MapGet("/api/system/version", () =>
{
    var assembly = typeof(Program).Assembly;
    var version = assembly.GetName().Version;

    return Results.Ok(new
    {
        Component = "api",
        Version = version is null ? "unkown" : $"{version.Major}.{version.Minor}." +
            $"{Math.Max(0, version.Build)}"
    });
}).RequireAuthorization("pages.admin.systemversions.view");

// ======================================================
// RESTORE DEVICE INVENTORY
// ======================================================

DeviceHeartbeat RestoreDevice(DeviceRecord record)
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

// ======================================================
// EXISTING ROLES AND PERMISSIONS SEEDER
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
        app.Logger.LogError(
            ex,
            "NODIVRA security initialization failed.");
    }
}

// ======================================================
// START NODIVRA API
// ======================================================

app.Run();