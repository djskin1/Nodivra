using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Nodivra.Infrastructure.Entities;

[Table("SecurityAuditEvents", Schema = "dbo")]
public sealed class SecurityAuditEventRecord
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    public DateTimeOffset OccurredUtc { get; set; } =
        DateTimeOffset.UtcNow;

    public Guid? ActorUserId { get; set; }

    [MaxLength(100)]
    public string? ActorName { get; set; }

    [Required]
    [MaxLength(100)]
    public string EventCode { get; set; } = "";

    [Required]
    [MaxLength(20)]
    public string Outcome { get; set; } = "";

    [MaxLength(50)]
    public string? TargetType { get; set; }

    [MaxLength(100)]
    public string? TargetId { get; set; }

    [MaxLength(64)]
    public string? IpAddress { get; set; }
}
