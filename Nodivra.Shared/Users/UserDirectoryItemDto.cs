
namespace Nodivra.Shared.Users;

/// <summary>
/// Accountbron in de NODIVRA-gebruikersadministratie.
/// </summary>
public static class UserSources
{
    public const string Local = "Local";
    public const string Microsoft365 = "M365";
}

/// <summary>
/// Gegevens die de API mag teruggeven aan het
/// gebruikersoverzicht.
///
/// Bevat bewust geen wachtwoordhashes,
/// authenticatiesleutels of MFA-geheimen.
/// </summary>
public sealed class UserDirectoryItemDto
{
    public Guid Id { get; set; }

    public string UserName { get; set; } = "";

    public string? Email { get; set; }

    public string? FirstName { get; set; }

    public string? LastName { get; set; }

    public string? Role { get; set; }

    public string Source { get; set; } =
        UserSources.Local;
}
