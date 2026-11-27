using Microsoft.EntityFrameworkCore;
using System.ClientModel.Primitives;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace Nodivra.Infrastructure.Entities;

[Table("UserPasskeys")]
[Index(nameof(CredentialId), IsUnique = true)]
public sealed class NodivraPasskeyRecord
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid UserId { get; set; }

    [ForeignKey(nameof(UserId))]
    public NodivraUserRecord User { get; set; } = null;

    [Required]
    [MaxLength(1024)]
    public byte[] CredentialId { get; set; } = [];

    [Required]
    public byte[] PublicKey { get; set; } = [];

    [Required]
    [MaxLength(16)]
    public byte[] UserHandle { get; set; } = [];

    public long SignCount { get; set; }

    [Required]
    [MaxLength(100)]
    public string Name { get; set; } = "";

    public DateTimeOffset CreatedUtc { get; set; }
        = DateTimeOffset.UtcNow;

    public DateTimeOffset? LastUsedUtc { get; set; }

    public bool IsBackupEligible { get; set; }

    public bool IsBackedUp { get; set; }
}
