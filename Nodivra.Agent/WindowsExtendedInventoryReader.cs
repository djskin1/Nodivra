
using System.Diagnostics;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Win32;
using Nodivra.Shared;

namespace Nodivra.Agent;

public static class WindowsExtendedInventoryReader
{
    public static async Task EnrichAsync(
        DeviceHeartbeat device,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        var info = new DeviceExtendedInventory();

        ReadComputer(info, logger);
        ReadBios(info, logger);
        ReadMotherboard(info, logger);
        ReadBootTime(info, logger);
        ReadLastLogin(info, logger);
        ReadNetwork(info, logger);
        ReadFirewall(info, logger);
        ReadAntivirus(info, logger);
        ReadRestartStatus(info, logger);
        ReadInstalledApplications(info, logger);
        ReadProcesses(info, logger);
        WindowsEventLogReader.ReadInto(info, logger);


        await ReadJoinStatusAsync(
            info, logger, cancellationToken);

        device.Extended = info;

        logger.LogInformation(
            "Extended inventory complete: {Computer}",
            device.ComputerName);
    }

    // COMPUTER / USER / DOMAIN

    private static void ReadComputer(
        DeviceExtendedInventory info, ILogger logger)
    {
        Query(@"root\cimv2",
            "SELECT Manufacturer, Model, UserName, Domain, " +
            "PartOfDomain FROM Win32_ComputerSystem",
            logger,
            item =>
            {
                info.Manufacturer = Text(item, "Manufacturer");
                info.Model = Text(item, "Model");

                info.LastSignedInUser = Text(item, "UserName");
                info.DomainName = Text(item, "Domain");

                if (Bool(item, "PartOfDomain") == true)
                    info.JoinType = "DomainJoined";
            });

        // Windows onthoudt vaak de laatst aangemelde
        // accountnaam. Dit kan ook een oudere waarde zijn.
        if (string.IsNullOrWhiteSpace(info.LastSignedInUser))
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI");

                info.LastSignedInUser =
                    key?.GetValue("LastLoggedOnUser")?.ToString();
            }
            catch (Exception ex)
            {
                logger.LogDebug(ex,
                    "Last signed-in user unavailable.");
            }
        }
    }

    // HARDWARE

    private static void ReadBios(
        DeviceExtendedInventory info, ILogger logger)
    {
        Query(@"root\cimv2",
            "SELECT Name, SMBIOSBIOSVersion, SerialNumber " +
            "FROM Win32_BIOS",
            logger,
            item =>
            {
                info.BiosName = Text(item, "Name");
                info.BiosVersion =
                    Text(item, "SMBIOSBIOSVersion");
                info.SerialNumber =
                    Text(item, "SerialNumber");
            });
    }

    private static void ReadMotherboard(
        DeviceExtendedInventory info, ILogger logger)
    {
        Query(@"root\cimv2",
            "SELECT Manufacturer, Product FROM Win32_BaseBoard",
            logger,
            item =>
            {
                info.MotherboardManufacturer =
                    Text(item, "Manufacturer");

                info.MotherboardModel =
                    Text(item, "Product");
            });
    }

    // LAST REBOOT

    private static void ReadBootTime(
        DeviceExtendedInventory info, ILogger logger)
    {
        Query(@"root\cimv2",
            "SELECT LastBootUpTime FROM Win32_OperatingSystem",
            logger,
            item =>
            {
                info.LastBootUtc = WmiTime(
                    Text(item, "LastBootUpTime"));
            });
    }

    // ACTIVE INTERACTIVE LOGON SESSION

    private static void ReadLastLogin(
        DeviceExtendedInventory info, ILogger logger)
    {
        Query(@"root\cimv2",
            "SELECT StartTime, LogonType FROM Win32_LogonSession " +
            "WHERE LogonType = 2 OR LogonType = 10 OR LogonType = 11",
            logger,
            item =>
            {
                var timestamp = WmiTime(
                    Text(item, "StartTime"));

                if (timestamp.HasValue &&
                    (!info.LastInteractiveLogonUtc.HasValue ||
                     timestamp > info.LastInteractiveLogonUtc))
                {
                    info.LastInteractiveLogonUtc = timestamp;
                }
            });
    }

    // INTERNAL IP ADDRESSES

    private static void ReadNetwork(
        DeviceExtendedInventory info, ILogger logger)
    {
        try
        {
            var addresses = NetworkInterface
                .GetAllNetworkInterfaces()
                .Where(n =>
                    n.OperationalStatus == OperationalStatus.Up &&
                    n.NetworkInterfaceType !=
                        NetworkInterfaceType.Loopback)
                .SelectMany(n => n.GetIPProperties()
                    .UnicastAddresses)
                .Where(a =>
                    a.Address.AddressFamily ==
                    AddressFamily.InterNetwork)
                .Select(a => a.Address.ToString())
                .Where(ip => !ip.StartsWith("169.254."))
                .Distinct()
                .OrderBy(ip => ip)
                .ToList();

            info.InternalIpv4Addresses = addresses;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex,
                "Unable to read network interfaces.");
        }
    }

    // WINDOWS FIREWALL

    private static void ReadFirewall(
        DeviceExtendedInventory info, ILogger logger)
    {
        Query(@"root\StandardCimv2",
            "SELECT Name, Enabled FROM MSFT_NetFirewallProfile",
            logger,
            item =>
            {
                info.FirewallProfiles.Add(
                    new FirewallProfileInventory
                    {
                        Name = Text(item, "Name"),
                        Enabled = Bool(item, "Enabled")
                    });
            });
    }

    // ANTIVIRUS

    private static void ReadAntivirus(
        DeviceExtendedInventory info, ILogger logger)
    {
        // Windows Security Center:
        // Niet op iedere Windows Server beschikbaar.
        Query(@"root\SecurityCenter2",
            "SELECT displayName FROM AntiVirusProduct",
            logger,
            item =>
            {
                var name = Text(item, "displayName");

                if (!string.IsNullOrWhiteSpace(name) &&
                    !info.Antivirus.Products.Contains(
                        name, StringComparer.OrdinalIgnoreCase))
                {
                    info.Antivirus.Products.Add(name);
                }
            });

        // Microsoft Defender:
        Query(@"root\Microsoft\Windows\Defender",
            "SELECT AntivirusEnabled, RealTimeProtectionEnabled, " +
            "AntivirusSignatureVersion, AntivirusSignatureAge " +
            "FROM MSFT_MpComputerStatus",
            logger,
            item =>
            {
                info.Antivirus.DefenderEnabled =
                    Bool(item, "AntivirusEnabled");

                info.Antivirus.DefenderRealtimeProtection =
                    Bool(item, "RealTimeProtectionEnabled");

                info.Antivirus.DefenderSignatureVersion =
                    Text(item, "AntivirusSignatureVersion");

                var age = UInt(item, "AntivirusSignatureAge");

                // 65535 staat voor onbekend/niet bijgewerkt.
                if (age.HasValue && age.Value < 65535)
                {
                    info.Antivirus.DefenderSignatureAgeDays =
                        (int)age.Value;
                }

                if (info.Antivirus.DefenderEnabled == true &&
                    !info.Antivirus.Products.Contains(
                        "Microsoft Defender Antivirus",
                        StringComparer.OrdinalIgnoreCase))
                {
                    info.Antivirus.Products.Add(
                        "Microsoft Defender Antivirus");
                }
            });
    }

    // RESTART REQUIRED

    private static void ReadRestartStatus(
        DeviceExtendedInventory info, ILogger logger)
    {
        try
        {
            using var update = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");

            using var cbs = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");

            info.RebootRequired =
                update is not null || cbs is not null;

            info.PatchStatus = info.RebootRequired == true
                ? "RestartRequired"
                : "NotChecked";
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex,
                "Unable to read reboot status.");

            info.RebootRequired = null;
            info.PatchStatus = "NotChecked";
        }
    }

    // INSTALLED APPLICATIONS

    private static void ReadInstalledApplications(
        DeviceExtendedInventory info, ILogger logger)
    {
        const string uninstallPath =
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

        foreach (var view in new[]
        {
            RegistryView.Registry64,
            RegistryView.Registry32
        })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(
                    RegistryHive.LocalMachine, view);

                using var uninstall =
                    root.OpenSubKey(uninstallPath);

                if (uninstall is null)
                    continue;

                foreach (var keyName in uninstall.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey =
                            uninstall.OpenSubKey(keyName);

                        if (appKey is null)
                            continue;

                        if (appKey.GetValue("SystemComponent")
                            ?.ToString() == "1")
                            continue;

                        var name = appKey.GetValue("DisplayName")
                            ?.ToString()?.Trim();

                        if (string.IsNullOrWhiteSpace(name))
                            continue;

                        var version = appKey
                            .GetValue("DisplayVersion")
                            ?.ToString() ?? "";

                        var publisher = appKey
                            .GetValue("Publisher")
                            ?.ToString() ?? "";

                        if (info.InstalledApplications.Any(a =>
                            a.Name.Equals(name,
                                StringComparison.OrdinalIgnoreCase) &&
                            a.Version.Equals(version,
                                StringComparison.OrdinalIgnoreCase) &&
                            a.Publisher.Equals(publisher,
                                StringComparison.OrdinalIgnoreCase)))
                            continue;

                        info.InstalledApplications.Add(
                            new InstalledApplicationInventory
                            {
                                Name = name,
                                Version = version,
                                Publisher = publisher,
                                UpdateStatus = "NotChecked"
                            });
                    }
                    catch (Exception ex)
                    {
                        logger.LogDebug(ex,
                            "Unable to inspect software entry.");
                    }
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex,
                    "Unable to read installed applications.");
            }
        }

        info.InstalledApplications = info.InstalledApplications
            .OrderBy(a => a.Name,
                StringComparer.OrdinalIgnoreCase)
            .ToList();

        info.SoftwareStatus = "NotChecked";
    }

    // RUNNING PROCESSES

    private static void ReadProcesses(
        DeviceExtendedInventory info, ILogger logger)
    {
        try
        {
            foreach (var process in Process.GetProcesses())
            {
                using (process)
                {
                    try
                    {
                        info.RunningProcesses.Add(
                            new RunningProcessInventory
                            {
                                Name = process.ProcessName,
                                ProcessId = process.Id
                            });
                    }
                    catch
                    {
                        // Sommige beschermde processen
                        // kunnen niet worden uitgelezen.
                    }
                }
            }

            info.RunningProcesses = info.RunningProcesses
                .OrderBy(p => p.Name,
                    StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex,
                "Unable to read running processes.");
        }
    }

    // ENTRA / DOMAIN JOIN

    private static async Task ReadJoinStatusAsync(
        DeviceExtendedInventory info,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        Process? process = null;

        try
        {
            var executable = Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.System),
                "dsregcmd.exe");

            var startInfo = new ProcessStartInfo
            {
                FileName = executable,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            startInfo.ArgumentList.Add("/status");

            process = Process.Start(startInfo);

            if (process is null)
                return;

            using var timeout =
                CancellationTokenSource.CreateLinkedTokenSource(
                    cancellationToken);

            timeout.CancelAfter(TimeSpan.FromSeconds(8));

            var outputTask = process.StandardOutput
                .ReadToEndAsync(timeout.Token);

            var errorTask = process.StandardError
                .ReadToEndAsync(timeout.Token);

            await process.WaitForExitAsync(timeout.Token);

            var output = await outputTask;
            await errorTask;

            bool? azureJoined = null;
            bool? domainJoined = null;

            foreach (var line in output.Split('\n'))
            {
                var parts = line.Trim().Split(':', 2);

                if (parts.Length != 2)
                    continue;

                var key = parts[0].Trim();
                var value = parts[1].Trim();

                if (key.Equals("AzureAdJoined",
                    StringComparison.OrdinalIgnoreCase))
                {
                    azureJoined = value.Equals(
                        "YES", StringComparison.OrdinalIgnoreCase);
                }

                if (key.Equals("DomainJoined",
                    StringComparison.OrdinalIgnoreCase))
                {
                    domainJoined = value.Equals(
                        "YES", StringComparison.OrdinalIgnoreCase);
                }

                if (key.Equals("DomainName",
                    StringComparison.OrdinalIgnoreCase))
                {
                    info.DomainName = value;
                }
            }

            if (azureJoined == true && domainJoined == true)
                info.JoinType = "HybridJoined";
            else if (azureJoined == true && domainJoined == false)
                info.JoinType = "EntraJoined";
            else if (azureJoined == false && domainJoined == true)
                info.JoinType = "DomainJoined";
            else if (azureJoined == false && domainJoined == false)
                info.JoinType = "Local";
            // Bij onvolledige uitvoer behouden we
            // de eerder vastgestelde status.
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            logger.LogWarning(
                "dsregcmd timed out.");
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex,
                "Unable to determine Entra join status.");
        }
        finally
        {
            if (process is not null)
            {
                try
                {
                    if (!process.HasExited)
                        process.Kill(entireProcessTree: true);
                }
                catch
                {
                }

                process.Dispose();
            }
        }
    }

    // WMI HELPER

    private static void Query(
        string namespacePath,
        string query,
        ILogger logger,
        Action<ManagementObject> action)
    {
        try
        {
            using var searcher =
                new ManagementObjectSearcher(
                    new ManagementScope(
                        $@"\\.\{namespacePath}"),
                    new ObjectQuery(query));

            using var results = searcher.Get();

            foreach (ManagementObject item in results)
            {
                using (item)
                {
                    action(item);
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex,
                "WMI query failed: {Query}", query);
        }
    }

    private static string? Text(
        ManagementObject item, string property)
    {
        return item[property]?.ToString()?.Trim();
    }

    private static bool? Bool(
        ManagementObject item, string property)
    {
        var value = item[property];

        if (value is null)
            return null;

        return Convert.ToBoolean(value);
    }

    private static uint? UInt(
        ManagementObject item, string property)
    {
        var value = item[property];

        if (value is null)
            return null;

        return Convert.ToUInt32(value);
    }

    private static DateTimeOffset? WmiTime(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        try
        {
            var localTime =
                ManagementDateTimeConverter.ToDateTime(value);

            return new DateTimeOffset(localTime)
                .ToUniversalTime();
        }
        catch
        {
            return null;
        }
    }
}
