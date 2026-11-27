using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Nodivra.Agent;

public static class AgentTokenStore
{
    private static readonly string DirectoryPath =
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData),
            "Nodivra");

    private static readonly string TokenPath =
        Path.Combine(
            DirectoryPath,
            "agent-token.dat");

    private static bool IsValid(string? token)
    {
        return token is { Length: 64 } &&
               token.All(Uri.IsHexDigit);
    }

    // ==============================================
    // LOAD EXISTING AGENT CREDENTIAL
    // ==============================================

    public static string Load(
        IHostEnvironment environment,
        IConfiguration configuration)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Nodivra Agent requires Windows.");
        }

        // Alleen in Development mag de sleutel uit
        // User Secrets worden gelezen.
        var developmentToken =
            configuration["Agent:Token"];

        if (environment.IsDevelopment() &&
            IsValid(developmentToken))
        {
            return developmentToken!.ToUpperInvariant();
        }

        if (!File.Exists(TokenPath))
        {
            throw new InvalidOperationException(
                "No provisioned Nodivra agent credential found.");
        }

        var encrypted = File.ReadAllBytes(TokenPath);

        var plainBytes = ProtectedData.Unprotect(
            encrypted,
            null,
            DataProtectionScope.LocalMachine);

        try
        {
            var token = Encoding.UTF8.GetString(plainBytes);

            if (!IsValid(token))
            {
                throw new InvalidOperationException(
                    "Invalid stored agent token.");
            }

            return token.ToUpperInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    // ==============================================
    // INSTALL NEW AGENT CREDENTIAL
    // ==============================================

    public static void Provision(string token)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException();
        }

        if (!IsValid(token))
        {
            throw new ArgumentException(
                "Invalid agent token.");
        }

        token = token.ToUpperInvariant();

        var systemSid = new SecurityIdentifier(
            WellKnownSidType.LocalSystemSid,
            null);

        var adminsSid = new SecurityIdentifier(
            WellKnownSidType.BuiltinAdministratorsSid,
            null);

        Directory.CreateDirectory(DirectoryPath);

        // Alleen Administrators en SYSTEM.
        var directorySecurity = new DirectorySecurity();

        directorySecurity.SetAccessRuleProtection(
            true,
            false);

        foreach (var sid in new[] { systemSid, adminsSid })
        {
            directorySecurity.AddAccessRule(
                new FileSystemAccessRule(
                    sid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit |
                    InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
        }

        new DirectoryInfo(DirectoryPath)
            .SetAccessControl(directorySecurity);

        var plainBytes = Encoding.UTF8.GetBytes(token);

        try
        {
            var encrypted = ProtectedData.Protect(
                plainBytes,
                null,
                DataProtectionScope.LocalMachine);

            File.WriteAllBytes(TokenPath, encrypted);

            var fileSecurity = new FileSecurity();

            fileSecurity.SetAccessRuleProtection(
                true,
                false);

            foreach (var sid in new[] { systemSid, adminsSid })
            {
                fileSecurity.AddAccessRule(
                    new FileSystemAccessRule(
                        sid,
                        FileSystemRights.FullControl,
                        AccessControlType.Allow));
            }

            new FileInfo(TokenPath)
                .SetAccessControl(fileSecurity);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }
}