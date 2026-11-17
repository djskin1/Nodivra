
namespace Nodivra.Shared;

public sealed class DeviceExtendedInventory
{
    // User / identity
    public string? LastSignedInUser { get; set; }
    public DateTimeOffset? LastInteractiveLogonUtc { get; set; }

    // Domain / Microsoft Entra
    public string JoinType { get; set; } = "Unknown";
    public string? DomainName { get; set; }

    // Hardware
    public string? Manufacturer { get; set; }
    public string? Model { get; set; }
    public string? SerialNumber { get; set; }
    public string? MotherboardManufacturer { get; set; }
    public string? MotherboardModel { get; set; }
    public string? BiosName { get; set; }
    public string? BiosVersion { get; set; }

    // Network
    public List<string> InternalIpv4Addresses { get; set; } = [];

    // Boot / patch management
    public DateTimeOffset? LastBootUtc { get; set; }
    public bool? RebootRequired { get; set; }
    public string PatchStatus { get; set; } = "NotChecked";

    // Antivirus / firewall
    public AntivirusInventory Antivirus { get; set; } = new();
    public List<FirewallProfileInventory> FirewallProfiles
    { get; set; } = [];

    // Applications
    public List<InstalledApplicationInventory> InstalledApplications
    { get; set; } = [];

    public string SoftwareStatus { get; set; } = "NotChecked";

    // Running processes
    public List<RunningProcessInventory> RunningProcesses
    { get; set; } = [];

    //windows event logs
    public List<WindowsEventInfo> WindowsEvents { get; set; } = [];
    public DateTimeOffset? WindowsEventsReadUtc { get; set; }
    public string WindowsEventsStatus { get; set; } = "NotCollected";
}

public sealed class AntivirusInventory
{
    public List<string> Products { get; set; } = [];

    public bool? DefenderEnabled { get; set; }
    public bool? DefenderRealtimeProtection { get; set; }

    public string? DefenderSignatureVersion { get; set; }
    public int? DefenderSignatureAgeDays { get; set; }
}

public sealed class FirewallProfileInventory
{
    public string Name { get; set; } = "";
    public bool? Enabled { get; set; }
}

public sealed class InstalledApplicationInventory
{
    public string Name { get; set; } = "";
    public string Version { get; set; } = "";
    public string Publisher { get; set; } = "";

    public string UpdateStatus { get; set; } = "NotChecked";
}

public sealed class RunningProcessInventory
{
    public string Name { get; set; } = "";
    public int ProcessId { get; set; }
}
