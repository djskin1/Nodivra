
namespace Nodivra.Shared.Users;

public sealed class MyProfileDto
{
    public Guid Id { get; set; }

    public string UserName { get; set; } = "";

    public string? Role { get; set; }

    public string Source { get; set; } = UserSources.Local;

    public string? Email { get; set; }

    public string? FirstName { get; set; }

    public string? LastName { get; set; }

    // Null means no saved preference yet.
    // The existing browser language remains the fallback.
    public string? PreferredLanguage { get; set; }

    public string DisplayNameMode { get; set; } = "UserName";

    public string DisplayName
    {
        get
        {
            if(DisplayNameMode == "FullName" && !string.IsNullOrWhiteSpace(FirstName) && !string.IsNullOrWhiteSpace(LastName))
            {
                return $"{FirstName.Trim()} {LastName.Trim()}";
            }
            return UserName;
        }
    }
}
