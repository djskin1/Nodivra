using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using Microsoft.EntityFrameworkCore;

namespace Nodivra.Infrastructure.Entities;

[Table("AgentCredentials", Schema = "dbo")]
[Index(nameof(TokenHash), IsUnique = true)]
public sealed class NodivraAgentCredentialRecord
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required]
    [MaxLength(100)]
    public string Name { get; set; } = "";

    [Required]
    [MaxLength(64)]
    public string TokenHash { get; set; } = "";

    public DateTimeOffset CreatedUtc { get; set; }
        = DateTimeOffset.UtcNow;

    public DateTimeOffset? RevokedUtc { get; set; }
}