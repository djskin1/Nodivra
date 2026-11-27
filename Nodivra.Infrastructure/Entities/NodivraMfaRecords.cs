using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using Microsoft.EntityFrameworkCore;

namespace Nodivra.Infrastructure.Entities;

// ==============================================
// MFA SETTINGS PER USER
// ==============================================

[Table("UserMfa")]
public sealed class UserMfaRecord
{
    [Key]
    public Guid UserId { get; set; }

    public string? SecretProtected { get; set; }

    public string? PendingSecretProtected { get; set; }

    public DateTimeOffset? PendingExpiresUtc { get; set; }

    public DateTimeOffset? EnabledUtc { get; set; }

    public long? LastAcceptedTimeStep { get; set; }
}

// ==============================================
// RECOVERY CODES
// ==============================================

[Table("UserMfaRecoveryCode")]
[PrimaryKey(nameof(UserId), nameof(CodeHash))]
public sealed class UserMfaRecoveryCodeRecord
{
    public Guid UserId { get; set; }

    [MaxLength(64)]
    public string CodeHash { get; set; } = "";
}

// ==============================================
// TEMPORARY LOGIN CHALLENGE
// ==============================================

[Table("UserMfaLoginChallenge")]
public sealed class UserMfaLoginChallengeRecord
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    public Guid UserId { get; set; }

    public DateTimeOffset ExpiresUtc { get; set; }

    public int AttemptsRemaining { get; set; } = 5;

    public DateTimeOffset? UsedUtc { get; set; }
}