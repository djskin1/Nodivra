
using System.Security.Cryptography;

namespace Nodivra.Api.Setup;

public sealed class SetupBootstrapGuard
{
    private readonly byte[]? _expectedToken;

    public SetupBootstrapGuard(IConfiguration configuration)
    {
        string? configuredToken =
            configuration["NodivraSetup:BootstrapToken"];

        if (string.IsNullOrWhiteSpace(configuredToken))
        {
            return;
        }

        try
        {
            byte[] tokenBytes =
                Convert.FromBase64String(configuredToken);

            if (tokenBytes.Length == 32)
            {
                _expectedToken = tokenBytes;
            }
        }
        catch (FormatException)
        {
            // Ongeldige configuratie:
            // setup blijft geblokkeerd.
        }
    }

    // Controleert of een geldige bootstrap-token
    // is ingesteld in de configuratie.
    public bool IsConfigured =>
        _expectedToken is { Length: 32 };

    // Gebruikt door SetupEndpoints.cs
    public bool IsValid(string? suppliedToken)
    {
        return Validate(suppliedToken);
    }

    // Controleert de aangeleverde bootstrap-token.
    public bool Validate(string? suppliedToken)
    {
        if (!IsConfigured ||
            string.IsNullOrWhiteSpace(suppliedToken))
        {
            return false;
        }

        try
        {
            byte[] suppliedBytes =
                Convert.FromBase64String(suppliedToken);

            if (suppliedBytes.Length != 32)
            {
                return false;
            }

            return CryptographicOperations.FixedTimeEquals(
                _expectedToken!,
                suppliedBytes);
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
