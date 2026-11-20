
using System.ComponentModel.DataAnnotations;

namespace Nodivra.Shared.Users;

public sealed class UpdateLocalUserRequest
{
    [Required]
    [EmailAddress]
    [StringLength(254)]
    public string Email { get; set; } = string.Empty;

    [StringLength(100)]
    public string? FirstName { get; set; }

    [StringLength(100)]
    public string? LastName { get; set; }
}
