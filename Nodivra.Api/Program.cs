using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging.EventLog;
using Nodivra.Api.Security;
using Nodivra.Api.Setup;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;
using Nodivra.Shared;
using System.ComponentModel;
using System.Text.Json;
using System.Security.Cryptography;

// ======================================================
// NODIVRA STARTUP MODE
// ======================================================

var initializeDatabase = args.Any(argument =>
    string.Equals(
        argument,
        "--initialize-database",
        StringComparison.OrdinalIgnoreCase) ||

    string.Equals(
        argument,
        "--NodivraSetup:InitializeDatabase=true",
        StringComparison.OrdinalIgnoreCase));

var applicationArgs = args
    .Where(argument =>
        !string.Equals(
            argument,
            "--initialize-database",
            StringComparison.OrdinalIgnoreCase) &&

        !string.Equals(
            argument,
            "--NodivraSetup:InitializeDatabase=true",
            StringComparison.OrdinalIgnoreCase))
    .ToArray();

var isWindowsService =
    OperatingSystem.IsWindows() &&
    WindowsServiceHelpers.IsWindowsService();

var builder =
    WebApplication.CreateBuilder(
        new WebApplicationOptions
        {
            Args = applicationArgs,

            ContentRootPath =
                isWindowsService
                    ? AppContext.BaseDirectory
                    : null
        });

// ======================================================
// WINDOWS SERVICE HOSTING
// ======================================================

if (OperatingSystem.IsWindows() &&
    isWindowsService)
{
    if (initializeDatabase ||
        builder.Environment.IsDevelopment())
    {
        throw new InvalidOperationException(
            "NODIVRA SERVICE | Invalid API service mode.");
    }

    builder.Services.AddWindowsService(options =>
    {
        options.ServiceName =
            NodivraServiceIdentity.ApiServiceName;
    });

    builder.Logging.AddFilter<EventLogLoggerProvider>(
        "Nodivra",
        LogLevel.Information);
}

// ======================================================
// INSTALLED PRODUCTION CONFIGURATION
// ======================================================

if (!builder.Environment.IsDevelopment())
{
    if (!OperatingSystem.IsWindows())
    {
        throw new PlatformNotSupportedException(
            "NODIVRA | Production requires Windows.");
    }

    if (!initializeDatabase)
    {
        if (!isWindowsService)
        {
            throw new InvalidOperationException(
                "NODIVRA SERVICE | Production API must " +
                "run as a Windows service.");
        }

        NodivraServiceIdentity.Require(
            NodivraDeploymentPaths.Api);

        NodivraProductionLayout.ValidateRuntime(
            NodivraDeploymentPaths.Api);
    }
    else
    {
        NodivraProductionLayout
            .ValidateConfigurationFile(
                NodivraDeploymentPaths.Api);
    }

    var configurationPath =
        NodivraDeploymentPaths.RequireConfigurationFile(
            NodivraDeploymentPaths.Api);

    NodivraServerConfiguration.Load(
        builder.Configuration,
        configurationPath,
        isWeb: false,
        databaseSetupOnly: initializeDatabase);

    Console.WriteLine(
        "NODIVRA DEPLOYMENT | Component: Api");

    Console.WriteLine(
        $"NODIVRA DEPLOYMENT | " +
        $"Configuration: {configurationPath}");
}
else
{
    Console.WriteLine(
        "NODIVRA DEPLOYMENT | Development configuration");
}

// ======================================================
// DATABASE INSTALLATION / UPGRADE MODE
// ======================================================

if (initializeDatabase)
{
    using var loggerFactory =
        LoggerFactory.Create(logging =>
        {
            logging.AddSimpleConsole();
        });

    var setupLogger =
        loggerFactory.CreateLogger(
            "Nodivra.DatabaseSetup");

    var setupConnection =
        builder.Configuration.GetConnectionString(
            "NodivraDatabase");

    if (string.IsNullOrWhiteSpace(setupConnection))
    {
        throw new InvalidOperationException(
            "NODIVRA SQL | Setup database " +
            "connection is missing.");
    }

    setupLogger.LogInformation(
        "NODIVRA SETUP | Database installation started.");

    await NodivraDatabaseInitializer.InitializeAsync(
        setupConnection,
        setupLogger);

    setupLogger.LogInformation(
        "NODIVRA SETUP | Database installation SUCCESS.");

    return;
}

// ======================================================
// NODIVRA TLS SECURITY POLICY
// ======================================================

var isDevelopment =
    builder.Environment.IsDevelopment();

var requireTls13 =
    !isDevelopment ||
    builder.Configuration.GetValue<bool>(
        NodivraTlsPolicy.RequireTls13ConfigurationKey,
        NodivraTlsPolicy.DefaultRequireTls13);

var requireHybridOnly =
    !isDevelopment ||
    builder.Configuration.GetValue<bool>(
        NodivraWindowsTlsPolicy
            .RequireHybridOnlyConfigurationKey,
        false);

// Validate Windows before starting the API.

if (isDevelopment)
{
    await NodivraWindowsTlsPolicy.ValidateAsync(
        requireTls13,

        requireHybridPreferred:
            requireHybridOnly,

        requireHybridOnly:
            requireHybridOnly,

        writeLog:
            Console.WriteLine);
}
else
{
    builder.Services.AddNodivraStartupCheck(
        (services, cancellationToken) =>
        {
            var logger = services
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger("Nodivra.Tls");

            return NodivraWindowsTlsPolicy.ValidateAsync(
                requireTls13,

                requireHybridPreferred:
                    requireHybridOnly,

                requireHybridOnly:
                    requireHybridOnly,

                writeLog:
                    message => logger.LogInformation(
                        "{TlsMessage}",
                        message));
        });
}

NodivraTlsCertificatePolicy.ValidateConfiguration(
    builder.Configuration,
    isDevelopment,
    Console.WriteLine);

// ======================================================
// EXPLICIT PRODUCTION TLS CERTIFICATE BINDING
// ======================================================


using var productionCertificateBinding =
    isDevelopment
        ? null
        : new NodivraKestrelCertificateBinding();

if (!isDevelopment)
{
    builder.WebHost.PreferHostingUrls(false);

    // ==================================================
    // AUTOMATIC PRODUCTION CERTIFICATE RENEWAL
    // ==================================================

    builder.Services.AddHostedService<
        NodivraCertificateRenewalService>(
        services =>
            new NodivraCertificateRenewalService(
                productionCertificateBinding!,

                builder.Configuration,

                NodivraDeploymentPaths.GetConfigurationFile(
                    NodivraDeploymentPaths.Api),

                () =>
                {
                    if (!OperatingSystem.IsWindows())
                    {
                        throw new PlatformNotSupportedException(
                            "NODIVRA | Production requires Windows.");
                    }

                    NodivraProductionLayout
                        .ValidateConfigurationFile(
                            NodivraDeploymentPaths.Api);
                },

                services.GetRequiredService<
                    ILogger<NodivraCertificateRenewalService>>()));
}

builder.WebHost.ConfigureKestrel(options =>
{
    if (productionCertificateBinding is not null)
    {
        productionCertificateBinding.Configure(
            options,
            builder.Configuration);

        return;
    }

    // Preserve existing Development behavior.

    options.ConfigureHttpsDefaults(https =>
    {
        https.SslProtocols =
            NodivraTlsPolicy.GetProtocols(
                requireTls13);

        if (requireHybridOnly)
        {
            https.OnAuthenticate = (_, ssl) =>
            {
                ssl.EnabledSslProtocols =
                    System.Security.Authentication
                        .SslProtocols.Tls13;

                ssl.AllowTlsResume = false;
            };
        }
    });
});



// ======================================================
// DATABASE CONFIGURATION
// ======================================================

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


    var windowsUser = "Not available";

    if (OperatingSystem.IsWindows())
    {
        using var windowsIdentity =
            System.Security.Principal.WindowsIdentity
                .GetCurrent();

        windowsUser = windowsIdentity.Name;
    }

    Console.WriteLine(
        "NODIVRA SQL CHECK | " +
        $"Server: {sql.DataSource} | " +
        $"Database: {sql.InitialCatalog} | " +
        $"Windows Auth: {sql.IntegratedSecurity} | " +
        $"Windows User: {windowsUser}");


    builder.Services.AddDbContext<NodivraDbContext>(
        options => options.UseSqlServer(connectionString));
}
else
{
    throw new InvalidOperationException(
        "NODIVRA SQL | Database connection string " +
        "is missing.");
}

// ======================================================
// EXISTING NODIVRA SERVICES
// ======================================================

builder.Services.AddSingleton<SetupBootstrapGuard>();
builder.Services.AddScoped<SetupDatabaseService>();

builder.Services.AddScoped<NodivraPermissionChecker>();
builder.Services.AddScoped<NodivraAgentRegistry>();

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


// ======================================================
// NODIVRA ML-DSA-65 PUBLIC KEY VERIFICATION
// ======================================================

using var pqcJwtKeys =
    new NodivraPqcJwtKeyStore(
        signing: false,

        isDevelopment:
            isDevelopment,

        publicDirectory:
            isDevelopment
                ? null
                : NodivraDeploymentPaths
                    .GetJwtPublicDirectory());

// Production requires a provisioned public keyring.
// Development preserves the existing parallel startup.

if (!isDevelopment)
{
    var activeJwtKeyId =
        pqcJwtKeys.ValidatePublicRing();

    Console.WriteLine(
        $"NODIVRA JWT | Active public KeyId: " +
        $"{activeJwtKeyId}");

    Console.WriteLine(
        "NODIVRA JWT | Public keyring validation SUCCESS");
}

Console.WriteLine(
    "NODIVRA JWT | Algorithm: ML-DSA-65");

Console.WriteLine(
    "NODIVRA JWT | Mode: Public key verification only");

var pqcValidationLogged = 0;

var jwtHttpContextAccessor =
    new HttpContextAccessor();

builder.Services.AddSingleton<IHttpContextAccessor>(
    jwtHttpContextAccessor);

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

        ValidIssuer =
            NodivraCryptoPolicy.JwtIssuer,

        ValidateAudience = true,

        ValidAudience =
            NodivraCryptoPolicy.JwtAudience,

        ValidateIssuerSigningKey = true,

        ValidAlgorithms =
            new[]
            {
                NodivraCryptoPolicy.PqcSignatureAlgorithm
            },

        ValidateLifetime = true,

        RequireExpirationTime = true,

        RequireSignedTokens = true,

        ClockSkew =
            NodivraCryptoPolicy.JwtClockSkew,

        TryAllIssuerSigningKeys = false,

        CryptoProviderFactory =
        new CryptoProviderFactory
        {
            CacheSignatureProviders = false
        },

            IssuerSigningKeyResolver =
        (_, _, keyId, _) =>
        {
            var context =
                jwtHttpContextAccessor.HttpContext;

            if (context is null)
            {
                return Array.Empty<SecurityKey>();
            }

            return pqcJwtKeys.Resolve(
                keyId,

                resource =>
                    context.Response.RegisterForDispose(
                        resource));
        }
    };

        // Verify that JWT owner is still active.
        options.Events = new JwtBearerEvents
        {
            OnAuthenticationFailed = context =>
            {
                var logger = context.HttpContext.RequestServices
                    .GetRequiredService<ILoggerFactory>()
                    .CreateLogger("Nodivra.JWT");

                logger.LogError(
                    "NODIVRA JWT | Authentication failed: {ErrorType}",
                    context.Exception.GetType().Name);

                return Task.CompletedTask;
            },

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
                    var logger = context.HttpContext.RequestServices
                        .GetRequiredService<ILoggerFactory>()
                        .CreateLogger("Nodivra.JWT");

                    logger.LogWarning(
                        "NODIVRA JWT | User rejected: {UserId} | " +
                        "Active: {Active} | HasRole: {HasRole}",
                        userId,
                        active,
                        hasRole);

                    context.Fail("User account is not active.");
                }
                else if (Interlocked.Exchange(
                    ref pqcValidationLogged, 1) == 0)
                {
                    var logger = context.HttpContext.RequestServices
                        .GetRequiredService<ILoggerFactory>()
                        .CreateLogger("Nodivra.JWT");

                    logger.LogInformation(
                        "NODIVRA PQC | ML-DSA-65 JWT VALIDATION SUCCESS");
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
NodivraDataProtectionConfiguration.Configure(
    builder.Services,

    applicationName:
        "Nodivra.Api",

    isDevelopment:
        isDevelopment,

    productionDirectory:
        isDevelopment
            ? null
            : NodivraDeploymentPaths
                .GetDataProtectionDirectory(
                    NodivraDeploymentPaths.Api));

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
// PRODUCTION STARTUP VALIDATION
// ======================================================

if (!isDevelopment)
{
    builder.Services.AddNodivraStartupCheck(
        async (services, cancellationToken) =>
        {
            var logger = services
    .GetRequiredService<ILoggerFactory>()
    .CreateLogger("Nodivra.Api");

            // Validate the installed production TLS certificate.

            productionCertificateBinding!.Initialize(builder.Configuration, message => logger.LogInformation(
                "{TlsMessage}",
                message));

            await NodivraDatabaseReadiness.ValidateAsync(
                            connectionString
                    ?? throw new InvalidOperationException(
                        "Database configuration is missing."),

                logger,

                cancellationToken);

            NodivraDataProtectionConfiguration.Validate(
                services,

                NodivraDeploymentPaths
                    .GetDataProtectionDirectory(
                        NodivraDeploymentPaths.Api),

                logger);

            logger.LogInformation(
                "NODIVRA SERVICE | API startup checks SUCCESS");
        });
}

// ======================================================
// BUILD APPLICATION
// ======================================================

var app = builder.Build();


// ======================================================
// TLS SECURITY STATUS
// ======================================================

app.Logger.LogInformation(
    "NODIVRA TLS | Component: Nodivra.Api");

app.Logger.LogInformation(
    "NODIVRA TLS | Allowed protocols: {Protocols}",
    NodivraTlsPolicy.GetProtocols(requireTls13));

app.Logger.LogInformation(
    "NODIVRA TLS | Preferred key exchange: {Group}",
    NodivraTlsPolicy.PreferredKeyExchangeGroup);

app.Logger.LogInformation(
    "NODIVRA TLS | Key exchange provider: Operating system");


// ======================================================
// POST-QUANTUM CAPABILITY CHECK
// ======================================================

NodivraPqcCapabilities.Check(
    app.Logger,
    "Nodivra.Api");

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
// DATABASE INITIALIZATION
// ======================================================


if (app.Environment.IsDevelopment())
{
    await NodivraDatabaseInitializer.InitializeAsync(
        connectionString
            ?? throw new InvalidOperationException(
                "Database configuration is missing."),

        app.Logger);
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
// AGENT INSTALLER PROVISIONING
// ======================================================

app.MapPost(
    "/api/agents/enrollment-token",
    async Task<IResult> (
        AgentEnrollmentIssueRequest request,
        NodivraAgentRegistry registry,
        HttpContext context,
        CancellationToken cancellationToken) =>
    {
        if (!context.Request.IsHttps)
            return Results.StatusCode(403);

        var name = NodivraAgentRegistry.NormalizeName(
            request.ComputerName);

        if (name is null)
            return Results.BadRequest("Invalid computer name.");

        var token = await registry.IssueEnrollmentTokenAsync(
            name,
            cancellationToken);

        if (token is null)
        {
            return Results.Conflict(
                "Agent already registered or disabled.");
        }

        context.Response.Headers.CacheControl = "no-store";

        return Results.Ok(
            new AgentEnrollmentGrant(name, token));
    })
    .RequireAuthorization("devices.manage");



// ======================================================
// AGENT ENROLLMENT
// ======================================================

app.MapPost(
    "/api/agents/enroll",
    async Task<IResult> (
        AgentEnrollmentRequest request,
        NodivraAgentRegistry registry,
        HttpContext context,
        CancellationToken cancellationToken) =>
    {
        if (!context.Request.IsHttps)
            return Results.StatusCode(403);

        // Bestaande productie- en herregistratie behouden.
        var registered = await registry.EnrollAsync(
            request,
            cancellationToken);

        if (registered)
            return Results.NoContent();

        // Automatische lokale ontwikkelregistratie.
        var remoteIp = context.Connection.RemoteIpAddress;

        if (remoteIp?.IsIPv4MappedToIPv6 == true)
            remoteIp = remoteIp.MapToIPv4();

        if (!app.Environment.IsDevelopment() ||
            !OperatingSystem.IsWindows() ||
            remoteIp is null ||
            !System.Net.IPAddress.IsLoopback(remoteIp) ||
            !string.IsNullOrWhiteSpace(request.EnrollmentToken) ||
            !string.Equals(
                request.ComputerName,
                Environment.MachineName,
                StringComparison.OrdinalIgnoreCase) ||
            request.DevelopmentProof is not
            { Length: > 0 and <= 4096 })
        {
            return Results.Unauthorized();
        }

        try
        {
            var proof = ProtectedData.Unprotect(
                Convert.FromBase64String(
                    request.DevelopmentProof),
                null,
                DataProtectionScope.CurrentUser);

            if (!CryptographicOperations.FixedTimeEquals(
                    proof,
                    request.GetDevelopmentBinding()))
            {
                app.Logger.LogWarning(
                    "NODIVRA local Agent proof rejected.");

                return Results.Unauthorized();
            }
        }
        catch (Exception ex) when (
            ex is CryptographicException or FormatException)
        {
            app.Logger.LogWarning(
                "NODIVRA local Agent proof invalid: {ErrorType}",
                ex.GetType().Name);

            return Results.Unauthorized();
        }

        var token = await registry.IssueEnrollmentTokenAsync(
            request.ComputerName,
            cancellationToken);

        if (token is null)
        {
            return Results.Conflict(
                "Agent already registered or disabled.");
        }

        request.EnrollmentToken = token;

        registered = await registry.EnrollAsync(
            request,
            cancellationToken);

        if (registered)
        {
            app.Logger.LogInformation(
                "NODIVRA local Agent registered: {Computer}",
                request.ComputerName);
        }

        return registered
            ? Results.NoContent()
            : Results.Unauthorized();
    })
    .AllowAnonymous();


// ======================================================
// POST-QUANTUM AGENT KEY ROTATION
// ======================================================

app.MapPost(
    NodivraAgentPqcRotationProtocol.RotationPath,
    async Task<IResult> (
        AgentPqcRotationRequest request,
        NodivraAgentRegistry registry,
        HttpContext context,
        CancellationToken cancellationToken) =>
    {
        if (!context.Request.IsHttps)
        {
            return Results.StatusCode(403);
        }

        if (context.Request.QueryString.HasValue)
        {
            return Results.BadRequest();
        }

        var rotated =
            await registry.RotatePqcKeyAsync(
                request,
                cancellationToken);

        context.Response.Headers.CacheControl =
            "no-store";

        if (!rotated)
        {
            return Results.Unauthorized();
        }

        return Results.NoContent();
    })
    .WithMetadata(
        new Microsoft.AspNetCore.Mvc
            .RequestSizeLimitAttribute(32 * 1024))
    .AllowAnonymous();


// ======================================================
// SECURE AGENT RECOVERY
// ======================================================

app.MapPost(
    NodivraAgentRecoveryProtocol.RecoveryPath,
    async Task<IResult> (
        AgentEnrollmentRequest request,
        NodivraAgentRegistry registry,
        HttpContext context,
        CancellationToken cancellationToken) =>
    {
        if (!context.Request.IsHttps)
        {
            return Results.StatusCode(403);
        }

        if (context.Request.QueryString.HasValue)
        {
            return Results.BadRequest();
        }

        context.Response.Headers.CacheControl =
            "no-store";

        var recovered =
            await registry.RecoverAsync(
                request,
                cancellationToken);

        return recovered
            ? Results.NoContent()
            : Results.Unauthorized();
    })
    .WithMetadata(
        new Microsoft.AspNetCore.Mvc
            .RequestSizeLimitAttribute(32 * 1024))
    .AllowAnonymous();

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
    context.User.FindFirst(
        "nodivra.agent.computer")?.Value;

        if (computerName is null ||
            !string.Equals(
                computerName,
                NodivraAgentRegistry.NormalizeName(device.ComputerName),
                StringComparison.Ordinal))
        {
            return Results.StatusCode(403);
        }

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
// START NODIVRA API
// ======================================================

app.Run();