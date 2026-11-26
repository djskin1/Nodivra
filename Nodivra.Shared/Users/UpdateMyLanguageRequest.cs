using System.ComponentModel.DataAnnotations;

namespace Nodivra.Shared.Users;

public sealed class UpdateMyLanguageRequest
{
    [Required]
    [RegularExpression("^(nl-NL|en-US)$")]
    public string Language { get; set; } = "";
}
