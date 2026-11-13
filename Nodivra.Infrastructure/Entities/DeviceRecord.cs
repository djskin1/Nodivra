
namespace Nodivra.Infrastructure.Entities;

public sealed class DeviceRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public string ComputerName { get; set; } = "";

    public DateTimeOffset FirstSeenUtc { get; set; }

    public DateTimeOffset LastSeenUtc { get; set; }

    public string OperatingSystem { get; set; } = "";

    public string AgentVersion { get; set; } = "";

    public string InventoryJson { get; set; } = "{}";
}
