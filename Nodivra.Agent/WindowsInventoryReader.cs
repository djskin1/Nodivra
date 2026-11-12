
using System.Management;
using Microsoft.Win32;
using Nodivra.Shared;

namespace Nodivra.Agent;

public static class WindowsInventoryReader
{
    public static DeviceHeartbeat Read(ILogger logger)
    {
        var device = new DeviceHeartbeat
        {
            ComputerName = Environment.MachineName,
            OsArchitecture = Environment.Is64BitOperatingSystem
                ? "64-bit" : "32-bit",
            AgentVersion = typeof(WindowsInventoryReader)
                .Assembly.GetName().Version?.ToString() ?? "Onbekend",
            TimestampUtc = DateTimeOffset.UtcNow
        };

        // Windows-release en build
        try
        {
            using var registry = RegistryKey.OpenBaseKey(
                RegistryHive.LocalMachine,
                RegistryView.Registry64);

            using var key = registry.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion");

            device.WindowsRelease =
                key?.GetValue("DisplayVersion")?.ToString()
                ?? "Onbekend";

            var build = key?.GetValue("CurrentBuildNumber")
                ?.ToString() ?? "Onbekend";

            var revision = key?.GetValue("UBR")?.ToString();

            device.OsBuild = revision is null
                ? build
                : $"{build}.{revision}";
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex,
                "Windows-release kon niet worden gelezen.");
        }

        // Windows-editie en OS-architectuur
        Query(
            "SELECT Caption, OSArchitecture " +
            "FROM Win32_OperatingSystem",
            logger,
            item =>
            {
                device.OperatingSystem =
                    Text(item, "Caption");

                var architecture = Text(item, "OSArchitecture");

                if (!string.IsNullOrWhiteSpace(architecture))
                    device.OsArchitecture = architecture;
            });

        // Processoren
        Query(
            "SELECT Name, NumberOfCores, " +
            "NumberOfLogicalProcessors FROM Win32_Processor",
            logger,
            item =>
            {
                device.Processors.Add(new ProcessorInfo
                {
                    Name = Text(item, "Name"),
                    Cores = Number(item, "NumberOfCores"),
                    Threads = Number(
                        item, "NumberOfLogicalProcessors")
                });
            });

        // Geheugenmodules
        Query(
            "SELECT Capacity, ConfiguredClockSpeed, " +
            "PartNumber FROM Win32_PhysicalMemory",
            logger,
            item =>
            {
                var size = GiB(item, "Capacity");

                device.MemoryModules.Add(new MemoryModuleInfo
                {
                    SizeGiB = size,
                    SpeedMHz = Number(
                        item, "ConfiguredClockSpeed"),
                    PartNumber = Text(item, "PartNumber")
                });

                device.TotalMemoryGiB += size;
            });

        // Videokaarten
        Query(
            "SELECT Name FROM Win32_VideoController",
            logger,
            item =>
            {
                var name = Text(item, "Name");

                if (!string.IsNullOrWhiteSpace(name))
                    device.Gpus.Add(name);
            });

        // Fysieke opslagapparaten
        Query(
            "SELECT Model, Size FROM Win32_DiskDrive",
            logger,
            item =>
            {
                device.StorageDevices.Add(new StorageInfo
                {
                    Model = Text(item, "Model"),
                    SizeGiB = GiB(item, "Size")
                });
            });

        // Lokale volumes, waaronder C: en D:
        Query(
            "SELECT DeviceID, Size, FreeSpace " +
            "FROM Win32_LogicalDisk WHERE DriveType = 3",
            logger,
            item =>
            {
                device.Volumes.Add(new VolumeInfo
                {
                    DriveLetter = Text(item, "DeviceID"),
                    TotalGiB = GiB(item, "Size"),
                    FreeGiB = GiB(item, "FreeSpace")
                });
            });

        return device;
    }

    private static void Query(
        string query,
        ILogger logger,
        Action<ManagementObject> action)
    {
        try
        {
            using var searcher =
                new ManagementObjectSearcher(query);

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
                "WMI-query mislukt: {Query}", query);
        }
    }

    private static string Text(
        ManagementObject item, string property)
    {
        return item[property]?.ToString()?.Trim() ?? "";
    }

    private static int Number(
        ManagementObject item, string property)
    {
        return int.TryParse(
            Text(item, property), out var value)
            ? value : 0;
    }

    private static double GiB(
        ManagementObject item, string property)
    {
        if (!ulong.TryParse(
            Text(item, property), out var bytes))
            return 0;

        return Math.Round(
            bytes / 1073741824.0, 2);
    }
}
