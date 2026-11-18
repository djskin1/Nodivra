using System;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;
using System.Xml.Serialization;
using Microsoft.EntityFrameworkCore;

namespace Nodivra.Infrastructure.Entities;

[Table("Roles", Schema = "dbo")]
[Index(nameof(Name), IsUnique = true)]
public sealed class RoleRecord
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required]
    [MaxLength(50)]
    public string Name { get; set; } = "";
    public bool IsSystem { get; set; }
}

[Table("Permissions", Schema = "dbo")]
[Index(nameof(Code), IsUnique = true)]
public sealed class PermissionRecord
{
    [Key]
    public Guid Id { get; set; } = Guid.NewGuid();

    [Required]
    [MaxLength(100)]
    public string Code { get; set; } = "";
}

[Table("RolePermissions", Schema = "dbo")]
[PrimaryKey(nameof(RoleId), nameof(PermissionId))]
public sealed class RolePermissionRecord
{
    public Guid RoleId { get; set; }
    
    [ForeignKey(nameof(RoleId))]
    public RoleRecord Role { get; set; } = null!;
    
    public Guid PermissionId { get; set; }

    [ForeignKey(nameof(PermissionId))]
    public PermissionRecord Permission { get; set; } = null!;
}
