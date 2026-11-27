using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Entities;

namespace Nodivra.Infrastructure.Entities;

public sealed class DeviceRecord
{
    public DbSet<DeviceRecord> Devices { get; set; } = null!;

    public Guid Id { get; set; } = Guid.NewGuid();

    public string ComputerName { get; set; } = "";

    public Guid? AgentId { get; set; }

    public DateTimeOffset FirstSeenUtc { get; set; }

    public DateTimeOffset LastSeenUtc { get; set; }

    public string OperatingSystem { get; set; } = "";

    public string AgentVersion { get; set; } = "";

    public string InventoryJson { get; set; } = "{}";
  
}
