
using System.Runtime.Versioning;
using System.Security.Principal;

namespace Nodivra.Shared;

public static class NodivraServiceIdentity
{
    // ==================================================
    // WINDOWS SERVICE NAMES
    // ==================================================

    public const string ApiServiceName =
        "Nodivra.Api";

    public const string WebServiceName =
        "Nodivra.Web";

    public const string AgentServiceName =
        "Nodivra.Agent";

    public static string GetServiceName(
        string component)
    {
        return component switch
        {
            NodivraDeploymentPaths.Api =>
                ApiServiceName,

            NodivraDeploymentPaths.Web =>
                WebServiceName,

            NodivraDeploymentPaths.Agent =>
                AgentServiceName,

            _ => throw new ArgumentException(
                "Invalid Nodivra component.",
                nameof(component))
        };
    }

    // ==================================================
    // WINDOWS VIRTUAL SERVICE ACCOUNTS
    // ==================================================

    public static string GetAccountName(
        string component)
    {
        return $@"NT SERVICE\{GetServiceName(component)}";
    }

    [SupportedOSPlatform("windows")]
    public static SecurityIdentifier GetServiceSid(
        string component)
    {
        return (SecurityIdentifier)new NTAccount(
            GetAccountName(component))
            .Translate(typeof(SecurityIdentifier));
    }

    // ==================================================
    // PRODUCTION IDENTITY VALIDATION
    // ==================================================

    public static void Require(
        string component)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "NODIVRA | Windows service identity required.");
        }

        using var identity =
            WindowsIdentity.GetCurrent();

        var expected =
            GetServiceSid(component);

        if (!expected.Equals(identity.User))
        {
            throw new UnauthorizedAccessException(
                $"NODIVRA | Invalid production identity. " +
                $"Expected: {GetAccountName(component)}");
        }

        Console.WriteLine(
            $"NODIVRA SERVICE | Identity: {identity.Name}");

        Console.WriteLine(
            "NODIVRA SERVICE | Identity validation SUCCESS");
    }
}