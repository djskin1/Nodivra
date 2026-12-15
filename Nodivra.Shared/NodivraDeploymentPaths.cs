namespace Nodivra.Shared;

public static class NodivraDeploymentPaths
{
    // ==================================================
    // COMPONENT NAMES
    // ==================================================

    public const string Api = "Api";

    public const string Web = "Web";

    public const string Agent = "Agent";

    // ==================================================
    // PRODUCTION ROOT DIRECTORY
    // ==================================================

    public static string GetProductionRoot()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "NODIVRA | Production requires Windows.");
        }

        var programData =
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData);

        if (string.IsNullOrWhiteSpace(programData))
        {
            throw new InvalidOperationException(
                "NODIVRA | ProgramData directory unavailable.");
        }

        return Path.Combine(
            programData,
            "Nodivra");
    }

    // ==================================================
    // COMPONENT VALIDATION
    // ==================================================

    private static void ValidateComponent(
        string component)
    {
        if (component is not (Api or Web or Agent))
        {
            throw new ArgumentException(
                "Invalid Nodivra component.",
                nameof(component));
        }
    }

    // ==================================================
    // PRODUCTION CONFIGURATION
    // ==================================================

    public static string GetConfigurationFile(
        string component)
    {
        ValidateComponent(component);

        return Path.Combine(
            GetProductionRoot(),
            "Config",
            component.ToLowerInvariant() + ".json");
    }

    public static string RequireConfigurationFile(
        string component)
    {
        var path =
            GetConfigurationFile(component);

        if (!File.Exists(path))
        {
            throw new InvalidOperationException(
                $"NODIVRA | Production configuration " +
                $"has not been provisioned: {path}");
        }

        return path;
    }

    // ==================================================
    // PERSISTENT COMPONENT DATA
    // ==================================================

    public static string GetStateDirectory(
        string component)
    {
        ValidateComponent(component);

        return Path.Combine(
            GetProductionRoot(),
            "Data",
            component);
    }

    // ==================================================
    // ASP.NET CORE DATA PROTECTION
    // ==================================================

    public static string GetDataProtectionDirectory(
        string component)
    {
        if (component is not (Api or Web))
        {
            throw new ArgumentException(
                "Invalid server component.",
                nameof(component));
        }

        return Path.Combine(
            GetStateDirectory(component),
            "DataProtection");
    }

    // ==================================================
    // POST-QUANTUM JWT STORAGE
    // ==================================================

    public static string GetJwtPublicDirectory()
    {
        return Path.Combine(
            GetProductionRoot(),
            "Security",
            "Jwt",
            "Public");
    }

    public static string GetJwtPrivateDirectory()
    {
        return Path.Combine(
            GetProductionRoot(),
            "Security",
            "Jwt",
            "Private");
    }

    public static string GetJwtProvisioningMarker()
    {
        return Path.Combine(
            GetJwtPrivateDirectory(),
            "initialize-jwt.pending");
    }

}
