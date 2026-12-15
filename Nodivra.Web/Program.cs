using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging.EventLog;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Security;
using Nodivra.Web.Components;
using Nodivra.Web.Localization;
using Nodivra.Web.Security;
using Nodivra.Shared;


// ======================================================
// NODIVRA JWT PROVISIONING MODE
// ======================================================

var initializeJwt = args.Any(argument =>
    string.Equals(
        argument,
        "--initialize-jwt",
        StringComparison.OrdinalIgnoreCase));

var applicationArgs = args
    .Where(argument =>
        !string.Equals(
            argument,
            "--initialize-jwt",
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
    if (initializeJwt ||
        builder.Environment.IsDevelopment())
    {
        throw new InvalidOperationException(
            "NODIVRA SERVICE | Invalid Web service mode.");
    }

    builder.Services.AddWindowsService(options =>
    {
        options.ServiceName =
            NodivraServiceIdentity.WebServiceName;
    });

    builder.Logging.AddFilter<EventLogLoggerProvider>(
        "Nodivra",
        LogLevel.Information);
}

// ======================================================
// INITIAL JWT KEY PROVISIONING
// ======================================================

if (initializeJwt)
{
    var provisioningDevelopment =
        builder.Environment.IsDevelopment();

    if (!provisioningDevelopment)
    {
        throw new InvalidOperationException(
            "NODIVRA SETUP | Production JWT provisioning " +
            "must run through the installed Web service.");
    }

    Console.WriteLine(
        "NODIVRA SETUP | JWT provisioning started.");

    Console.WriteLine(
        $"NODIVRA SETUP | Environment: " +
        $"{builder.Environment.EnvironmentName}");

    using var provisioningKeys =
        new NodivraPqcJwtKeyStore(
            signing: true,

            isDevelopment:
                provisioningDevelopment,

            publicDirectory:
                provisioningDevelopment
                    ? null
                    : NodivraDeploymentPaths
                        .GetJwtPublicDirectory(),

            privateDirectory:
                provisioningDevelopment
                    ? null
                    : NodivraDeploymentPaths
                        .GetJwtPrivateDirectory());

    provisioningKeys.RotateIfDue(
        allowInitialProvisioning: true);

    var keyId =
        provisioningKeys.ValidatePublicRing();

    Console.WriteLine(
        "NODIVRA SETUP | JWT algorithm: ML-DSA-65");

    Console.WriteLine(
        $"NODIVRA SETUP | JWT KeyId: {keyId}");

    Console.WriteLine(
        "NODIVRA SETUP | JWT provisioning SUCCESS.");

    return;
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

    if (!isWindowsService)
    {
        throw new InvalidOperationException(
            "NODIVRA SERVICE | Production Web must " +
            "run as a Windows service.");
    }

    NodivraServiceIdentity.Require(
        NodivraDeploymentPaths.Web);

    NodivraProductionLayout.ValidateRuntime(
        NodivraDeploymentPaths.Web);

    var configurationPath =
        NodivraDeploymentPaths.RequireConfigurationFile(
            NodivraDeploymentPaths.Web);

    NodivraServerConfiguration.Load(
        builder.Configuration,
        configurationPath,
        isWeb: true);

    Console.WriteLine(
        "NODIVRA DEPLOYMENT | Component: Web");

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


if (isDevelopment)
{
    await NodivraWindowsTlsPolicy.ValidateAsync(
        requireTls13,
        requireHybridPreferred: requireHybridOnly,
        requireHybridOnly: requireHybridOnly,
        writeLog: Console.WriteLine);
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
                requireHybridPreferred: requireHybridOnly,
                requireHybridOnly: requireHybridOnly,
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
                    NodivraDeploymentPaths.Web),

                () =>
                {
                    if (!OperatingSystem.IsWindows())
                    {
                        throw new PlatformNotSupportedException(
                            "NODIVRA | Production requires Windows.");
                    }

                    NodivraProductionLayout
                        .ValidateConfigurationFile(
                            NodivraDeploymentPaths.Web);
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
// NODIVRA ML-DSA-65 JWT SIGNING
// ======================================================

using var pqcJwtKeys =
    new NodivraPqcJwtKeyStore(
        signing: true,

        isDevelopment:
            isDevelopment,

        publicDirectory:
            isDevelopment
                ? null
                : NodivraDeploymentPaths
                    .GetJwtPublicDirectory(),

        privateDirectory:
            isDevelopment
                ? null
                : NodivraDeploymentPaths
                    .GetJwtPrivateDirectory());

// Development may initialize automatically.
// Production requires explicit provisioning.


// ======================================================
// ONE-TIME PRODUCTION JWT PROVISIONING
// ======================================================

var allowInitialJwtProvisioning = false;

if (!isDevelopment)
{
    var provisioningMarker =
        NodivraDeploymentPaths
            .GetJwtProvisioningMarker();

    if (File.Exists(provisioningMarker))
    {
        // Consume the one-time authorization before
        // generating the production signing key.

        File.Delete(provisioningMarker);

        allowInitialJwtProvisioning = true;

        Console.WriteLine(
            "NODIVRA JWT | Initial provisioning authorized");
    }
}

pqcJwtKeys.RotateIfDue(
    allowInitialProvisioning:
        allowInitialJwtProvisioning);


var activeJwtKeyId =
    pqcJwtKeys.ValidatePublicRing();

Console.WriteLine(
    "NODIVRA JWT | Algorithm: ML-DSA-65");

Console.WriteLine(
    $"NODIVRA JWT | Active KeyId: {activeJwtKeyId}");

Console.WriteLine(
    $"NODIVRA JWT | Storage: " +
    $"{(isDevelopment ? "Development" : "Production")}");

Console.WriteLine(
    "NODIVRA JWT | Signing key validation SUCCESS");

builder.Services.AddSingleton(pqcJwtKeys);

builder.Services.AddHostedService<
    NodivraPqcKeyRotationService>();

builder.Services.AddSingleton(
    new NodivraJwtTokenIssuer(pqcJwtKeys));

// Language
builder.Services.AddSingleton<UiCatalog>();
builder.Services.AddScoped<UiText>();

// Add services to the container.
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
builder.Services.AddScoped<Nodivra.Web.Services.NodivraUsersService>();

// ======================================================
// SECURE NODIVRA API CONNECTION
// ======================================================

var productionApiOrigin =
    isDevelopment
        ? null
        : NodivraTlsPolicy.RequireProductionApiOrigin(
            builder.Configuration["Api:BaseUrl"]);

builder.Services.AddHttpClient(
    "NodivraApi",
    client =>
    {
        client.BaseAddress =
            productionApiOrigin ??
            NodivraTlsPolicy.RequireHttpsUri(
                builder.Configuration["Api:BaseUrl"]);

        client.Timeout =
            TimeSpan.FromSeconds(10);
    })

    .ConfigurePrimaryHttpMessageHandler(
        services =>
        {
            var logger = services
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger("Nodivra.Tls");

            return NodivraTlsPolicy.CreateApiHandler(
                requireTls13,

                message => logger.LogInformation(
                    "{TlsMessage}",
                    message),

                disableTlsResumption:
                    requireHybridOnly,

                productionApiOrigin:
                    productionApiOrigin);
        });

// ======================================================
// NODIVRA WEB DATABASE
// ======================================================

var nodivraConnection =
    builder.Configuration.GetConnectionString(
        "NodivraDatabase");

if (string.IsNullOrWhiteSpace(nodivraConnection))
{
    throw new InvalidOperationException(
        "NODIVRA database connection string is missing.");
}

builder.Services.AddDbContext<NodivraDbContext>(
    options => options.UseSqlServer(nodivraConnection));

// ======================================================
// AUTHENTICATION
// ======================================================

builder.Services
    .AddAuthentication(NodivraAuthEndpoints.Scheme)
    .AddCookie(NodivraAuthEndpoints.Scheme, options =>
    {
        options.Cookie.Name = ".Nodivra.Auth";
        options.Cookie.HttpOnly = true;

        options.Cookie.SecurePolicy =
            CookieSecurePolicy.Always;

        options.Cookie.SameSite =
            SameSiteMode.Lax;

        options.LoginPath = "/login";
        options.AccessDeniedPath = "/login";

        options.ExpireTimeSpan =
            TimeSpan.FromHours(8);

        options.SlidingExpiration = false;
    });

// ======================================================
// ROLE AND PERMISSION AUTHORIZATION
// ======================================================

builder.Services.AddNodivraPermissions();

builder.Services.AddCascadingAuthenticationState();

builder.Services.AddScoped<NodivraApiClient>();

// ======================================================
// Users
//=======================================================
builder.Services.AddScoped<Nodivra.Web.Services.NodivraProfileService>();

// ======================================================
// MFA services
// ======================================================


NodivraDataProtectionConfiguration.Configure(
    builder.Services,

    applicationName:
        "Nodivra.Web",

    isDevelopment:
        isDevelopment,

    productionDirectory:
        isDevelopment
            ? null
            : NodivraDeploymentPaths
                .GetDataProtectionDirectory(
                    NodivraDeploymentPaths.Web));

builder.Services.AddScoped<NodivraMfaService>();
builder.Services.AddScoped<Nodivra.Infrastructure.Users.NodivraProfileRepository>();

// ======================================================
// LOGIN RATE LIMITING
// ======================================================

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode =
        StatusCodes.Status429TooManyRequests;

    options.AddPolicy("nodivra-login", context =>
        RateLimitPartition.GetFixedWindowLimiter(
            context.Connection.RemoteIpAddress?.ToString()
                ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 10,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true
            }));
});

// ======================================================
// PASSKEYS / WEBAUTHN
// ======================================================

builder.Services.AddDistributedMemoryCache();

builder.Services.AddSession(options =>
{
    options.Cookie.Name = ".Nodivra.Passkey.Session";
    options.Cookie.HttpOnly = true;
    options.Cookie.IsEssential = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Lax;

    options.IdleTimeout = TimeSpan.FromMinutes(5);
});

builder.Services.AddFido2(options =>
{
    options.RPID =
        builder.Configuration["Passkeys:RpId"]
        ?? "localhost";

    options.RPName = "Nodivra";

    options.Origins = new HashSet<string>(
        StringComparer.OrdinalIgnoreCase)
    {
        builder.Configuration["Passkeys:Origin"]
        ?? "https://localhost:7224"
    };
});

// ======================================================
// Default App Language
// ======================================================
builder.Services.AddScoped<Nodivra.Web.Services.NodivraAppLanguageService>();

// ======================================================
// Versioning
// ======================================================
builder.Services.AddScoped<Nodivra.Web.Services.NodivraVersionService>();

// ======================================================
// Security adit
// ======================================================
builder.Services.AddScoped<Nodivra.Infrastructure.Security.NodivraAuditService>();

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
                .CreateLogger("Nodivra.Web");

            // Initialize the exact validated TLS certificate.

            productionCertificateBinding!.Initialize(
                builder.Configuration,

                message => logger.LogInformation(
                    "{TlsMessage}",
                    message));

            // Validate database readiness.

            await NodivraDatabaseReadiness.ValidateAsync(
                nodivraConnection,
                logger,
                cancellationToken);

            NodivraDataProtectionConfiguration.Validate(
                services,

                NodivraDeploymentPaths
                    .GetDataProtectionDirectory(
                        NodivraDeploymentPaths.Web),

                logger);

            await using var scope =
                services.CreateAsyncScope();

            var database =
                scope.ServiceProvider
                    .GetRequiredService<NodivraDbContext>();

            var administratorExists =
                await (
                    from user in database.Users

                    join userRole in database.UserRoles
                        on user.Id equals userRole.UserId

                    join role in database.Roles
                        on userRole.RoleId equals role.Id

                    where user.IsActive &&
                          role.Name == "Administrator"

                    select user.Id

                ).AnyAsync(cancellationToken);

            if (!administratorExists)
            {
                throw new InvalidOperationException(
                    "NODIVRA SETUP | No active Administrator. " +
                    "Complete the server installation first.");
            }

            logger.LogInformation(
                "NODIVRA SERVICE | Web startup checks SUCCESS");
        });
}

var app = builder.Build();

// ======================================================
// TLS SECURITY STATUS
// ======================================================

app.Logger.LogInformation(
    "NODIVRA TLS | Component: Nodivra.Web");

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
    "Nodivra.Web");

// ======================================================
// Security
// ======================================================
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.UseSession();

// ======================================================
// NODIVRA - DIRECT HTTP PAGE SECURITY
// ======================================================

app.Use(async (context, next) =>
{
    var isPageRequest =
        HttpMethods.IsGet(context.Request.Method) &&
        context.Request.Headers.Accept.ToString()
            .Contains(
                "text/html",
                StringComparison.OrdinalIgnoreCase);

    if (!isPageRequest)
    {
        await next(context);
        return;
    }

    var path = context.Request.Path.Value ?? "";

    var required =
        Nodivra.Web.Components.Layout.NavMenu
            .RequiredPermissions(path);

    // Public, static and non-menu routes pass through.
    if (required is null || required.Length == 0)
    {
        await next(context);
        return;
    }

    if (context.User.Identity?.IsAuthenticated != true)
    {
        context.Response.Redirect("/login");
        return;
    }

    try
    {
        var accessService =
            context.RequestServices
                .GetRequiredService<
                    Nodivra.Infrastructure.Security.NodivraAccessService>();

        var access = await accessService.GetAccessAsync(
            context.User,
            context.RequestAborted);

        if (!access.AllowsAll(required))
        {
            context.Response.StatusCode =
                StatusCodes.Status403Forbidden;

            return;
        }
    }
    catch (Exception)
    {
        context.Response.StatusCode =
            StatusCodes.Status503ServiceUnavailable;

        return;
    }

    await next(context);
});


// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseHttpsRedirection();

app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();


app.MapNodivraAuth();
app.MapNodivraPasskeys();


// ======================================================
// DEVELOPMENT DATABASE AND ADMINISTRATOR BOOTSTRAP
// ======================================================

if (app.Environment.IsDevelopment())
{
    await NodivraDatabaseInitializer.InitializeAsync(
        nodivraConnection,
        app.Logger);

    try
    {
        await NodivraAuthEndpoints
            .BootstrapAdministratorAsync(
                app.Services,
                app.Configuration,
                app.Logger);
    }
    catch (Exception ex)
    {
        app.Logger.LogError(
            ex,
            "NODIVRA Administrator bootstrap failed.");

        throw;
    }
}

app.Run();
