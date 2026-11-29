
using System;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using Microsoft.EntityFrameworkCore;

namespace Nodivra.Infrastructure.Entities;

// ==============================================
// NODIVRA USER
// ==============================================

[Table("Users")]
[Index(nameof(NormalizedUserName), IsUnique = true)]
public sealed class NodivraUserRecord
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required]
    [MaxLength(100)]
    public string UserName { get; set; } = "";

    [Required]
    [MaxLength(100)]
    public string NormalizedUserName { get; set; } = "";

    [Required]
    public string PasswordHash { get; set; } = "";

    public bool IsActive { get; set; } = true;

    // ==============================================
    // ACCOUNT SOURCE
    // ==============================================

    [Required]
    [MaxLength(20)]
    public string Source { get; set; } = "Local";

    // ==============================================
    // MICROSOFT ENTRA ID
    //
    // Optional for local accounts.
    // ==============================================

    public Guid? EntraTenantId { get; set; }

    public Guid? EntraObjectId { get; set; }
}

// ==============================================
// USER ROLES
// ==============================================

[Table("UserRoles")]
[PrimaryKey(nameof(UserId), nameof(RoleId))]
public sealed class NodivraUserRoleRecord
{
    public Guid UserId { get; set; }

    [ForeignKey(nameof(UserId))]
    public NodivraUserRecord User { get; set; } = null!;

    public Guid RoleId { get; set; }

    [ForeignKey(nameof(RoleId))]
    public RoleRecord Role { get; set; } = null!;
}
