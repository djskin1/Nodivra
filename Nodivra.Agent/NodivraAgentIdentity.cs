
using System.Security.Cryptography;
using System.Text.Json;

namespace Nodivra.Agent;

public sealed record NodivraAgentIdentity(
    Guid AgentId,
    string AgentKey)
{

    public static string GetRootDirectory(
        IConfiguration configuration)
    {
        return Path.GetFullPath(
            configuration["Agent:StateDirectory"]
            ?? Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.LocalApplicationData),
                "Nodivra.Agent"));
    }

    public static string GetDirectory(
        IConfiguration configuration)
    {
        var root =
            GetRootDirectory(configuration);

        var pointerPath = Path.Combine(
            root,
            "active-generation");

        // Existing Agent installations remain compatible.

        if (!File.Exists(pointerPath))
            return root;

        var generation =
            File.ReadAllText(pointerPath).Trim();

        if (generation.Length != 73 ||
            !generation.StartsWith(
                "recovery-",
                StringComparison.Ordinal) ||
            !generation[9..].All(Uri.IsHexDigit))
        {
            throw new CryptographicException(
                "NODIVRA | Invalid Agent generation.");
        }

        var directory =
            Path.Combine(root, generation);

        if (!File.Exists(
                Path.Combine(
                    directory,
                    "agent.identity")))
        {
            throw new CryptographicException(
                "NODIVRA | Active recovered identity missing.");
        }

        return directory;
    }

    public static NodivraAgentIdentity LoadOrCreate(
        IConfiguration configuration)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Nodivra Agent requires Windows.");
        }

        var directory = GetDirectory(configuration);

        Directory.CreateDirectory(directory);

        var path = Path.Combine(
            directory, "agent.identity");

        if (File.Exists(path))
            return Load(path);

        var identity = new NodivraAgentIdentity(
            Guid.NewGuid(),
            Convert.ToHexString(
                RandomNumberGenerator.GetBytes(64)));

        var bytes =
            JsonSerializer.SerializeToUtf8Bytes(identity);

        var temporaryPath =
            Path.Combine(directory, $"{Guid.NewGuid():N}.tmp");

        try
        {
            var protectedBytes = ProtectedData.Protect(
                bytes,
                null,
                DataProtectionScope.CurrentUser);

            File.WriteAllBytes(
                temporaryPath, protectedBytes);

            try
            {
                File.Move(temporaryPath, path);
            }
            catch (IOException ex) when (
                ex.HResult == unchecked((int)0x80070050) ||
                ex.HResult == unchecked((int)0x800700B7))
            {
                if (!File.Exists(path))
                    throw;

                return Load(path);
            }

            return identity;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);

            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }
    }


    private static NodivraAgentIdentity Load(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Nodivra Agent requires Windows.");
        }

        var bytes = ProtectedData.Unprotect(
            File.ReadAllBytes(path),
            null,
            DataProtectionScope.CurrentUser);

        try
        {
            var identity =
                JsonSerializer.Deserialize<NodivraAgentIdentity>(
                    bytes);

            if (identity is null ||
                identity.AgentId == Guid.Empty ||
                identity.AgentKey is not { Length: 128 } ||
                !identity.AgentKey.All(Uri.IsHexDigit))
            {
                throw new InvalidOperationException(
                    "Invalid stored Nodivra Agent identity.");
            }

            return identity;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
