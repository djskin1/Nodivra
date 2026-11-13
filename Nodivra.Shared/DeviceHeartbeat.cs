
namespace Nodivra.Shared;

public class DeviceHeartbeat
{
    public string ComputerName { get; set; } = "";
    public string OperatingSystem { get; set; } = "";
    public string WindowsRelease { get; set; } = "";
    public string OsBuild { get; set; } = "";
    public string OsArchitecture { get; set; } = "";
    public string AgentVersion { get; set; } = "";

    public double TotalMemoryGiB { get; set; }

    public List<ProcessorInfo> Processors { get; set; } = [];
    public List<MemoryModuleInfo> MemoryModules { get; set; } = [];
    public List<string> Gpus { get; set; } = [];
    public List<StorageInfo> StorageDevices { get; set; } = [];
    public List<VolumeInfo> Volumes { get; set; } = [];

    public DateTimeOffset TimestampUtc { get; set; }

    public DeviceExtendedInventory Extended { get; set; } = new();
    public DateTimeOffset? FirstSeenUtc { get; set; }
    public string? ApiObservedIp { get; set; }
}

public class ProcessorInfo
{
    public string Name { get; set; } = "";
    public int Cores { get; set; }
    public int Threads { get; set; }
}

public class MemoryModuleInfo
{
    public double SizeGiB { get; set; }
    public int SpeedMHz { get; set; }
    public string PartNumber { get; set; } = "";
}

public class StorageInfo
{
    public string Model { get; set; } = "";
    public double SizeGiB { get; set; }
}

public class VolumeInfo
{
    public string DriveLetter { get; set; } = "";
    public double TotalGiB { get; set; }
    public double FreeGiB { get; set; }
}
