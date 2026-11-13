using System.Text.Json;

namespace Nodivra.Web.Localization;

public sealed class UiCatalog
{
    private readonly Dictionary<string, Dictionary<string, string>> _languages =
        new(StringComparer.OrdinalIgnoreCase);

    public UiCatalog(IWebHostEnvironment environment)
    {
        foreach (var language in new[] { "nl-NL", "en-US" })
        {
            var path = Path.Combine(
                environment.ContentRootPath,
                "Resources",
                $"{language}.json");

            var json = File.ReadAllText(path);

            _languages[language] =
                JsonSerializer.Deserialize<Dictionary<string, string>>(json)
                ?? throw new InvalidOperationException(
                    $"Invalid translation resource: {language}");
        }
    }

    public string Get(string language, string key)
    {
        if (_languages.TryGetValue(language, out var translations)
            && translations.TryGetValue(key, out var value))
        {
            return value;
        }

        // Terugvallen op Nederlands wanneer een vertaling ontbreekt.
        if (_languages["nl-NL"].TryGetValue(key, out var fallback))
            return fallback;

        // Ontbrekende keys zijn hierdoor zichtbaar tijdens ontwikkeling.
        return $"[{key}]";
    }
}

public sealed class UiText
{
    private readonly UiCatalog _catalog;

    public UiText(UiCatalog catalog)
    {
        _catalog = catalog;
    }

    public string Language { get; private set; } = "nl-NL";

    public event Action? Changed;

    public string this[string key] => _catalog.Get(Language, key);

    public string Error(string errorCode) =>
        this[$"Errors.{errorCode}"];

    public void SetLanguage(string language)
    {
        if (language is not ("nl-NL" or "en-US"))
            return;

        if (Language == language)
            return;

        Language = language;
        Changed?.Invoke();
    }
}
