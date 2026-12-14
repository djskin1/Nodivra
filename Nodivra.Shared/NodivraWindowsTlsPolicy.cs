
using System.Diagnostics;

namespace Nodivra.Shared;

public static class NodivraWindowsTlsPolicy
{
    // ==================================================
    // CONFIGURATION
    // ==================================================

    public const string RequireHybridOnlyConfigurationKey =
        "Tls:RequireHybridOnly";

    public const string RequiredGroup =
        "X25519_MLKEM768";

    // ==================================================
    // WINDOWS TLS POLICY VALIDATION
    // ==================================================

    public static async Task ValidateAsync(
        bool requireTls13,
        bool requireHybridPreferred,
        bool requireHybridOnly,
        Action<string> writeLog)
    {
        if ((requireHybridPreferred || requireHybridOnly) &&
            !requireTls13)
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Strict PQC policy requires TLS 1.3.");
        }

        string[] groups;

        try
        {
            groups = await GetWindowsTlsGroupsAsync();
        }
        catch (Exception ex)
        {
            writeLog("NODIVRA TLS | Windows policy verification failed | " +
                $"Error: {ex.GetType().Name} | " +
                $"Message: {ex.Message}");

            if (requireHybridPreferred || requireHybridOnly)
            {
                throw new InvalidOperationException(
                    "NODIVRA TLS | Required Windows TLS policy " +
                    "could not be verified.",
                    ex);
            }

            return;
        }

        writeLog(
            "NODIVRA TLS | Windows groups: " +
            string.Join(", ", groups));

        var hybridEnabled =
            groups.Contains(
                RequiredGroup,
                StringComparer.OrdinalIgnoreCase);

        var hybridPreferred =
            groups.Length > 0 &&
            string.Equals(
                groups[0],
                RequiredGroup,
                StringComparison.OrdinalIgnoreCase);

        var hybridOnly =
            groups.Length == 1 &&
            hybridPreferred;

        if (hybridOnly)
        {
            writeLog(
                "NODIVRA TLS | Policy: HYBRID_ONLY_CONFIGURED");
        }
        else if (hybridPreferred)
        {
            writeLog(
                "NODIVRA TLS | Policy: HYBRID_PREFERRED_WITH_FALLBACK");
        }
        else if (hybridEnabled)
        {
            writeLog(
                "NODIVRA TLS | Policy: HYBRID_ENABLED_NOT_PREFERRED");
        }
        else
        {
            writeLog(
                "NODIVRA TLS | Policy: HYBRID_NOT_ENABLED");
        }

        if (requireHybridOnly && !hybridOnly)
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Startup blocked. " +
                "Windows must be configured with only " +
                RequiredGroup + " for strict server mode.");
        }

        if (requireHybridPreferred && !hybridPreferred)
        {
            throw new InvalidOperationException(
                "NODIVRA TLS | Startup blocked. " +
                RequiredGroup +
                " must be the preferred Windows TLS group.");
        }

        writeLog(
            "NODIVRA TLS | Windows policy check SUCCESS");

        writeLog(
            "NODIVRA TLS | Negotiated key exchange group: " +
            "Not verified by policy check");
    }

    // ==================================================
    // READ WINDOWS TLS GROUPS
    // ==================================================

    private static async Task<string[]>
        GetWindowsTlsGroupsAsync()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "NODIVRA TLS | Windows Schannel is required.");
        }

        var powerShellPath = Path.Combine(
            Environment.SystemDirectory,
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        var startInfo = new ProcessStartInfo
        {
            FileName = powerShellPath,

            UseShellExecute = false,

            CreateNoWindow = true,

            RedirectStandardOutput = true,

            RedirectStandardError = true
        };

        startInfo.ArgumentList.Add("-NoLogo");
        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-Command");


        startInfo.ArgumentList.Add(
            """
                $ErrorActionPreference = 'Stop'

                TLS\Get-TlsEccCurve |
                Out-String -Stream -Width 4096 |
                ForEach-Object {
                    $_.Trim()
                } |
                Where-Object {
                $_.Length -gt 0
                }
            """);


        using var process =
            Process.Start(startInfo)
            ?? throw new InvalidOperationException(
                "Unable to inspect Windows TLS policy.");

        using var timeout =
            new CancellationTokenSource(
                TimeSpan.FromSeconds(15));

        try
        {
            var outputTask =
                process.StandardOutput.ReadToEndAsync(
                    timeout.Token);

            var errorTask =
                process.StandardError.ReadToEndAsync(
                    timeout.Token);

            await process.WaitForExitAsync(
                timeout.Token);

            var output = await outputTask;

            var error = await errorTask;

            if (process.ExitCode != 0 || !string.IsNullOrWhiteSpace(error))
            {
                throw new InvalidOperationException(
                    $"Windows TLS group query failed. " +
                    $"ExitCode: {process.ExitCode} | " +
                    $"Error: {error.Trim()}");
            }

            var groups = output
                .Split(
                    ['\r', '\n'],
                    StringSplitOptions.RemoveEmptyEntries)
                .Select(group => group.Trim())
                .Where(group => group.Length > 0)
                .ToArray();


            if (groups.Length == 0)
            {
                throw new InvalidOperationException(
                    "Windows returned no TLS groups.");
            }

            if (groups.Any(group =>
                    group.Any(character =>
                        !char.IsAsciiLetterOrDigit(character) &&
                        character != '_' &&
                        character != '-')))
            {
                throw new InvalidOperationException(
                    "Windows returned invalid TLS group output.");
            }

            return groups;

        }
        catch (OperationCanceledException)
        {
            if (!process.HasExited)
            {
                process.Kill(
                    entireProcessTree: true);
            }

            throw;
        }
    }
}