
using System.Globalization;
using System.Text.RegularExpressions;

namespace Nodivra.Web.Localization;

public sealed record UiLanguageOption(
    string Code,
    string Name,
    string Flag);

public static class UiLanguageCatalog
{
    private static readonly Regex LanguageFilePattern =
        new(
            @"^[a-z]{2,3}(?:-[a-zA-Z0-9]{2,8})+$",
            RegexOptions.IgnoreCase |
            RegexOptions.CultureInvariant);

    private static readonly HashSet<string> ExcludedFolders =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "bin",
            "obj",
            ".git",
            ".vs",
            "node_modules"
        };

    public static IReadOnlyList<UiLanguageOption> Discover(
        string projectDirectory)
    {
        var languages =
            new SortedDictionary<string, UiLanguageOption>(
                StringComparer.OrdinalIgnoreCase);

        var directories = new Stack<string>();
        directories.Push(projectDirectory);

        while (directories.Count > 0)
        {
            var directory = directories.Pop();

            foreach (var subdirectory in
                     Directory.EnumerateDirectories(directory))
            {
                var name = Path.GetFileName(subdirectory);

                if (!ExcludedFolders.Contains(name))
                    directories.Push(subdirectory);
            }

            foreach (var file in
                     Directory.EnumerateFiles(
                         directory,
                         "*.json"))
            {
                var code =
                    Path.GetFileNameWithoutExtension(file);

                if (!LanguageFilePattern.IsMatch(code))
                    continue;

                CultureInfo culture;

                try
                {
                    culture = CultureInfo.GetCultureInfo(code);
                }
                catch (CultureNotFoundException)
                {
                    continue;
                }

                if (culture.IsNeutralCulture)
                    continue;

                languages[culture.Name] =
                    new UiLanguageOption(
                        culture.Name,
                        culture.NativeName,
                        CreateFlag(culture.Name));
            }
        }

        return languages.Values.ToArray();
    }

    public static bool IsSupported(
        IReadOnlyList<UiLanguageOption> languages,
        string? code)
    {
        if (string.IsNullOrWhiteSpace(code))
            return false;

        return languages.Any(language =>
            string.Equals(
                language.Code,
                code,
                StringComparison.OrdinalIgnoreCase));
    }

    private static string CreateFlag(string languageCode)
    {
        string countryCode;

        try
        {
            countryCode = new RegionInfo(languageCode)
                .TwoLetterISORegionName
                .ToUpperInvariant();
        }
        catch (ArgumentException)
        {
            return "🌐";
        }

        if (countryCode.Length != 2 ||
            countryCode.Any(c => c < 'A' || c > 'Z'))
        {
            return "🌐";
        }

        return string.Concat(
            countryCode.Select(c =>
                char.ConvertFromUtf32(
                    0x1F1E6 + c - 'A')));
    }
}
