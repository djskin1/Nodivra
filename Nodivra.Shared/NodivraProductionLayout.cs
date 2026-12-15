using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Nodivra.Shared;

[SupportedOSPlatform("windows")]
public static class NodivraProductionLayout
{
    private static SecurityIdentifier Administrators =>
        new(
            WellKnownSidType.BuiltinAdministratorsSid,
            null);

    private static SecurityIdentifier SystemAccount =>
        new(
            WellKnownSidType.LocalSystemSid,
            null);

    private static SecurityIdentifier AuthenticatedUsers =>
        new(
            WellKnownSidType.AuthenticatedUserSid,
            null);

    private const InheritanceFlags Children =
        InheritanceFlags.ContainerInherit |
        InheritanceFlags.ObjectInherit;

    // ==================================================
    // BASE SECURITY RULES
    // ==================================================

    private static void AddRule(
        FileSystemSecurity security,
        SecurityIdentifier identity,
        FileSystemRights rights,
        InheritanceFlags inheritance)
    {
        security.AddAccessRule(
            new FileSystemAccessRule(
                identity,
                rights,
                inheritance,
                PropagationFlags.None,
                AccessControlType.Allow));
    }

    private static DirectorySecurity CreateDirectorySecurity()
    {
        var security = new DirectorySecurity();

        security.SetAccessRuleProtection(
            isProtected: true,
            preserveInheritance: false);

        security.SetOwner(Administrators);

        AddRule(
            security,
            Administrators,
            FileSystemRights.FullControl,
            Children);

        AddRule(
            security,
            SystemAccount,
            FileSystemRights.FullControl,
            Children);

        return security;
    }

    // ==================================================
    // STRUCTURAL DIRECTORY SECURITY
    // ==================================================

    private static DirectorySecurity ContainerSecurity()
    {
        var security =
            CreateDirectorySecurity();

        // Access to structural directories only.
        // This permission is not inherited.

        AddRule(
            security,
            AuthenticatedUsers,
            FileSystemRights.ReadAndExecute,
            InheritanceFlags.None);

        return security;
    }

    // ==================================================
    // COMPONENT PRIVATE DIRECTORY SECURITY
    // ==================================================

    private static DirectorySecurity ComponentSecurity(
        string component)
    {
        var security =
            CreateDirectorySecurity();

        AddRule(
            security,
            NodivraServiceIdentity.GetServiceSid(
                component),
            FileSystemRights.Modify,
            Children);

        return security;
    }

    // ==================================================
    // PUBLIC JWT DIRECTORY SECURITY
    // ==================================================

    private static DirectorySecurity JwtPublicSecurity()
    {
        var security =
            CreateDirectorySecurity();

        AddRule(
            security,
            NodivraServiceIdentity.GetServiceSid(
                NodivraDeploymentPaths.Web),

            FileSystemRights.Modify,
            Children);

        AddRule(
            security,
            NodivraServiceIdentity.GetServiceSid(
                NodivraDeploymentPaths.Api),

            FileSystemRights.ReadAndExecute,
            Children);

        return security;
    }

    // ==================================================
    // CONFIGURATION FILE SECURITY
    // ==================================================

    private static FileSecurity ConfigurationSecurity(
        string component)
    {
        var security = new FileSecurity();

        security.SetAccessRuleProtection(
            isProtected: true,
            preserveInheritance: false);

        security.SetOwner(Administrators);

        AddRule(
            security,
            Administrators,
            FileSystemRights.FullControl,
            InheritanceFlags.None);

        AddRule(
            security,
            SystemAccount,
            FileSystemRights.FullControl,
            InheritanceFlags.None);

        AddRule(
            security,
            NodivraServiceIdentity.GetServiceSid(
                component),

            FileSystemRights.Read,
            InheritanceFlags.None);

        return security;
    }

    // ==================================================
    // VERIFY EXPLICIT SECURITY RULES
    // ==================================================

    private static string[] GetRules(
        FileSystemSecurity security)
    {
        return security
            .GetAccessRules(
                includeExplicit: true,
                includeInherited: true,
                targetType: typeof(SecurityIdentifier))

            .Cast<FileSystemAccessRule>()

            .Select(rule =>
                $"{rule.IdentityReference.Value}|" +
                $"{(int)rule.FileSystemRights}|" +
                $"{(int)rule.InheritanceFlags}|" +
                $"{(int)rule.PropagationFlags}|" +
                $"{(int)rule.AccessControlType}|" +
                $"{rule.IsInherited}")

            .OrderBy(
                value => value,
                StringComparer.Ordinal)

            .ToArray();
    }

    private static void ValidateSecurity(
        FileSystemSecurity actual,
        FileSystemSecurity expected,
        string path)
    {
        if (!actual.AreAccessRulesProtected ||
            !Administrators.Equals(
                actual.GetOwner(
                    typeof(SecurityIdentifier))) ||

            !GetRules(actual).SequenceEqual(
                GetRules(expected),
                StringComparer.Ordinal))
        {
            throw new UnauthorizedAccessException(
                $"NODIVRA ACL | Unexpected security: {path}");
        }
    }

    // ==================================================
    // DIRECTORY VALIDATION
    // ==================================================

    private static void ValidateDirectory(
        string path,
        DirectorySecurity expected)
    {
        var directory =
            new DirectoryInfo(path);

        if (!directory.Exists)
        {
            throw new DirectoryNotFoundException(
                $"NODIVRA ACL | Missing directory: {path}");
        }

        if ((directory.Attributes &
             FileAttributes.ReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException(
                $"NODIVRA ACL | Reparse point forbidden: {path}");
        }

        var actual = directory.GetAccessControl(
            AccessControlSections.Access |
            AccessControlSections.Owner);

        ValidateSecurity(
            actual,
            expected,
            path);
    }

    private static void EnsureDirectory(
        string path,
        DirectorySecurity security,
        bool requireNew = false)
    {
        var directory =
            new DirectoryInfo(path);

        if (directory.Exists)
        {
            if (requireNew)
            {
                throw new InvalidOperationException(
                    $"NODIVRA ACL | Existing data must " +
                    $"not be overwritten: {path}");
            }
        }
        else
        {
            directory.Create(security);
        }

        ValidateDirectory(
            path,
            security);
    }

    // ==================================================
    // COMMON INSTALLATION DIRECTORIES
    // ==================================================

    private static void PrepareCommonDirectories()
    {
        var root =
            NodivraDeploymentPaths.GetProductionRoot();

        EnsureDirectory(
            root,
            ContainerSecurity());

        EnsureDirectory(
            Path.Combine(root, "Config"),
            ContainerSecurity());

        EnsureDirectory(
            Path.Combine(root, "Data"),
            ContainerSecurity());
    }

    // ==================================================
    // FRESH SERVER INSTALLATION
    // ==================================================

    public static void PrepareNewServer()
    {
        PrepareCommonDirectories();

        var root =
            NodivraDeploymentPaths.GetProductionRoot();

        EnsureDirectory(
            Path.Combine(root, "Security"),
            ContainerSecurity());

        EnsureDirectory(
            Path.Combine(root, "Security", "Jwt"),
            ContainerSecurity());

        EnsureDirectory(
            NodivraDeploymentPaths.GetStateDirectory(
                NodivraDeploymentPaths.Api),

            ComponentSecurity(
                NodivraDeploymentPaths.Api),

            requireNew: true);

        EnsureDirectory(
            NodivraDeploymentPaths.GetStateDirectory(
                NodivraDeploymentPaths.Web),

            ComponentSecurity(
                NodivraDeploymentPaths.Web),

            requireNew: true);

        EnsureDirectory(
            NodivraDeploymentPaths
                .GetDataProtectionDirectory(
                    NodivraDeploymentPaths.Api),

            ComponentSecurity(
                NodivraDeploymentPaths.Api),

            requireNew: true);

        EnsureDirectory(
            NodivraDeploymentPaths
                .GetDataProtectionDirectory(
                    NodivraDeploymentPaths.Web),

            ComponentSecurity(
                NodivraDeploymentPaths.Web),

            requireNew: true);

        EnsureDirectory(
            NodivraDeploymentPaths.GetJwtPublicDirectory(),

            JwtPublicSecurity(),

            requireNew: true);

        EnsureDirectory(
            NodivraDeploymentPaths.GetJwtPrivateDirectory(),

            ComponentSecurity(
                NodivraDeploymentPaths.Web),

            requireNew: true);

        // Only a confirmed fresh installation creates
        // this one-time provisioning marker.

        using var marker = new FileStream(
            NodivraDeploymentPaths
                .GetJwtProvisioningMarker(),

            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None);
    }

    // ==================================================
    // FRESH AGENT INSTALLATION
    // ==================================================

    public static void PrepareNewAgent()
    {
        PrepareCommonDirectories();

        EnsureDirectory(
            NodivraDeploymentPaths.GetStateDirectory(
                NodivraDeploymentPaths.Agent),

            ComponentSecurity(
                NodivraDeploymentPaths.Agent),

            requireNew: true);
    }


    // ==================================================
    // REQUIRE PRIVILEGED CONFIGURATION WRITER
    // ==================================================

    private static void RequireConfigurationWriter()
    {
        using var identity =
            WindowsIdentity.GetCurrent();

        var principal =
            new WindowsPrincipal(identity);

        if (!identity.IsSystem &&
            !principal.IsInRole(
                WindowsBuiltInRole.Administrator))
        {
            throw new UnauthorizedAccessException(
                "NODIVRA ACL | Configuration changes require " +
                "an elevated Administrator or SYSTEM.");
        }
    }

    // ==================================================
    // WRITE INITIAL COMPONENT CONFIGURATION
    // ==================================================

    public static void WriteInitialConfiguration(
        string component,
        string json)
    {
        RequireConfigurationWriter();

        PublishConfiguration(
            component,
            json,
            replaceExisting: false);
    }

    // ==================================================
    // SECURE CONFIGURATION PUBLICATION
    // ==================================================

    private static void PublishConfiguration(
        string component,
        string json,
        bool replaceExisting)
    {
        RequireConfigurationWriter();

        using var document =
            JsonDocument.Parse(json);

        if (document.RootElement.ValueKind !=
            JsonValueKind.Object)
        {
            throw new ArgumentException(
                "Invalid Nodivra configuration.");
        }

        var root =
            NodivraDeploymentPaths.GetProductionRoot();

        var path =
            NodivraDeploymentPaths
                .GetConfigurationFile(component);

        var directory =
            Path.GetDirectoryName(path)!;

        ValidateDirectory(
            root,
            ContainerSecurity());

        ValidateDirectory(
            directory,
            ContainerSecurity());

        if (replaceExisting)
        {
            ValidateConfigurationFile(component);
        }
        else if (File.Exists(path))
        {
            throw new InvalidOperationException(
                "NODIVRA | Existing configuration " +
                "must not be overwritten.");
        }

        var temporaryPath =
            Path.Combine(
                directory,
                $".{Path.GetFileName(path)}." +
                $"{Guid.NewGuid():N}.tmp");

        var temporaryCreated = false;

        try
        {
            var temporaryFile =
                new FileInfo(temporaryPath);

            using (var stream =
                FileSystemAclExtensions.Create(
                    temporaryFile,
                    FileMode.CreateNew,
                    FileSystemRights.FullControl,
                    FileShare.None,
                    4096,
                    FileOptions.WriteThrough,
                    ConfigurationSecurity(component)))
            {
                temporaryCreated = true;

                var content =
                    Encoding.UTF8.GetBytes(json);

                stream.Write(content);

                stream.Flush(flushToDisk: true);
            }

            // Verify the temporary file before publication.

            var security =
                temporaryFile.GetAccessControl(
                    AccessControlSections.Access |
                    AccessControlSections.Owner);

            ValidateSecurity(
                security,
                ConfigurationSecurity(component),
                temporaryPath);

            // Publish the completed file in the same directory.
            // Never truncate the active configuration file.

            File.Move(
                temporaryPath,
                path,
                overwrite: replaceExisting);

            temporaryCreated = false;

            ValidateConfigurationFile(component);

            Console.WriteLine(
                $"NODIVRA CONFIG | {component} " +
                "configuration publication SUCCESS");
        }
        finally
        {
            if (temporaryCreated &&
                File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    // ==================================================
    // CERTIFICATE FINGERPRINT VALIDATION
    // ==================================================

    private static string NormalizeCertificateFingerprint(
        string? fingerprint,
        bool allowEmpty = false)
    {
        var value =
            fingerprint?.Trim() ?? string.Empty;

        if (allowEmpty &&
            value.Length == 0)
        {
            return string.Empty;
        }

        if (value.Length != 64 ||
            !value.All(Uri.IsHexDigit))
        {
            throw new ArgumentException(
                "NODIVRA TLS | Invalid SHA-256 " +
                "certificate fingerprint.");
        }

        return value.ToUpperInvariant();
    }

    // ==================================================
    // STAGE CERTIFICATE REPLACEMENT
    // ==================================================

    public static void StageCertificateReplacement(
        string component,
        string expectedCommittedFingerprint,
        string replacementFingerprint)
    {
        var committed =
            NormalizeCertificateFingerprint(
                expectedCommittedFingerprint);

        var replacement =
            NormalizeCertificateFingerprint(
                replacementFingerprint);

        if (committed == replacement)
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Replacement certificate " +
                "is already committed.");
        }

        UpdateCertificateAuthorization(
            component,
            expectedCommitted: committed,
            expectedPending: string.Empty,
            newCommitted: committed,
            newPending: replacement);
    }

    // ==================================================
    // FINISH OR CANCEL CERTIFICATE REPLACEMENT
    // ==================================================

    public static void FinishCertificateReplacement(
        string component,
        string expectedCommittedFingerprint,
        string expectedReplacementFingerprint,
        bool commitReplacement)
    {
        var committed =
            NormalizeCertificateFingerprint(
                expectedCommittedFingerprint);

        var replacement =
            NormalizeCertificateFingerprint(
                expectedReplacementFingerprint);

        UpdateCertificateAuthorization(
            component,
            expectedCommitted: committed,
            expectedPending: replacement,
            newCommitted: commitReplacement
                ? replacement
                : committed,
            newPending: string.Empty);
    }

    // ==================================================
    // CONTROLLED CERTIFICATE AUTHORIZATION UPDATE
    // ==================================================

    private static void UpdateCertificateAuthorization(
        string component,
        string expectedCommitted,
        string expectedPending,
        string newCommitted,
        string newPending)
    {
        RequireConfigurationWriter();

        if (component is not
            (NodivraDeploymentPaths.Api or
             NodivraDeploymentPaths.Web))
        {
            throw new ArgumentException(
                "NODIVRA TLS | Invalid server component.");
        }

        ValidateConfigurationFile(component);

        var path =
            NodivraDeploymentPaths
                .GetConfigurationFile(component);

        // Serialize cooperating privileged writers.
        // The configuration directory already prevents
        // service accounts from creating or changing files.

        var lockPath =
            path + ".certificate-update.lock";

        using var updateLock =
            new FileStream(
                lockPath,
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.None);

        ValidateConfigurationFile(component);

        var configuration =
            JsonNode.Parse(
                File.ReadAllText(path),
                new JsonNodeOptions
                {
                    PropertyNameCaseInsensitive = true
                }) as JsonObject

            ?? throw new InvalidOperationException(
                "NODIVRA | Invalid installed configuration.");

        var tls =
            configuration["Tls"] as JsonObject

            ?? throw new InvalidOperationException(
                "NODIVRA TLS | TLS configuration missing.");

        var currentCommitted =
            NormalizeCertificateFingerprint(
                tls["CertificateSha256"]?.GetValue<string>());

        var currentPending =
            NormalizeCertificateFingerprint(
                tls["PendingCertificateSha256"]
                    ?.GetValue<string>(),
                allowEmpty: true);

        // Reject stale or conflicting update requests.

        if (currentCommitted != expectedCommitted ||
            currentPending != expectedPending)
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Certificate authorization " +
                "has changed. Reload the current state.");
        }

        tls["CertificateSha256"] =
            newCommitted;

        tls["PendingCertificateSha256"] =
            newPending;

        var json =
            configuration.ToJsonString(
                new JsonSerializerOptions
                {
                    WriteIndented = true
                });

        PublishConfiguration(
            component,
            json,
            replaceExisting: true);

        Console.WriteLine(
            $"NODIVRA TLS | {component} certificate " +
            "authorization update SUCCESS");
    }

    // ==================================================
    // CONFIGURATION VALIDATION
    // ==================================================

    public static void ValidateConfigurationFile(
        string component)
    {
        var root =
            NodivraDeploymentPaths.GetProductionRoot();

        ValidateDirectory(
            root,
            ContainerSecurity());

        ValidateDirectory(
            Path.Combine(root, "Config"),
            ContainerSecurity());

        var path =
            NodivraDeploymentPaths
                .GetConfigurationFile(component);

        var file = new FileInfo(path);

        if (!file.Exists ||
            (file.Attributes &
             FileAttributes.ReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException(
                $"NODIVRA ACL | Invalid configuration: {path}");
        }

        var actual = file.GetAccessControl(
            AccessControlSections.Access |
            AccessControlSections.Owner);

        ValidateSecurity(
            actual,
            ConfigurationSecurity(component),
            path);
    }

    // ==================================================
    // RUNTIME SECURITY VALIDATION
    // ==================================================

    public static void ValidateRuntime(
        string component)
    {
        ValidateConfigurationFile(component);

        var root =
            NodivraDeploymentPaths.GetProductionRoot();

        ValidateDirectory(
            Path.Combine(root, "Data"),
            ContainerSecurity());

        ValidateDirectory(
            NodivraDeploymentPaths.GetStateDirectory(
                component),

            ComponentSecurity(component));

        if (component == NodivraDeploymentPaths.Agent)
        {
            return;
        }

        ValidateDirectory(
            NodivraDeploymentPaths
                .GetDataProtectionDirectory(component),

            ComponentSecurity(component));

        ValidateDirectory(
            Path.Combine(root, "Security"),
            ContainerSecurity());

        ValidateDirectory(
            Path.Combine(root, "Security", "Jwt"),
            ContainerSecurity());

        ValidateDirectory(
            NodivraDeploymentPaths.GetJwtPublicDirectory(),

            JwtPublicSecurity());

        if (component == NodivraDeploymentPaths.Web)
        {
            ValidateDirectory(
                NodivraDeploymentPaths.GetJwtPrivateDirectory(),

                ComponentSecurity(
                    NodivraDeploymentPaths.Web));
        }

        Console.WriteLine(
            "NODIVRA ACL | Runtime security validation SUCCESS");
    }
}
