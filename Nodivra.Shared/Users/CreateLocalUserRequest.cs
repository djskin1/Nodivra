using System.ComponentModel.DataAnnotations;

namespace Nodivra.Shared.Users;

public sealed class CreateLocalUserRequest
{
    [Required]
    [StringLength(100, MinimumLength = 3)]
    public string UserName { get; set; } = "";

    [Required]
    [EmailAddress]
    [StringLength(254)]
    public string Email { get; set; } = "";

    [StringLength(100)]
    public string? FirstName { get; set; }

    [StringLength(100)]
    public string? LastName { get; set; }

    [Required]
    [StringLength(128, MinimumLength = 16)]
    public string Password { get; set; } = "";

    [Required]
    public Guid RoleId { get; set; }
}

public sealed class CreateLocalUserRoleDto
{
    public Guid Id { get; set; }
    public string Name { get; set; } = "";
}

public sealed class CreateLocalUserResultDto
{
    public Guid Id { get; set; }
    public string UserName { get; set; } = "";
}