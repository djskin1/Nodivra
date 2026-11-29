
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Web.Security;

namespace Nodivra.Web.Services;

public sealed class NodivraVersionService
{
    private readonly NodivraDbContext _database;
    private readonly NodivraApiClient _api;
    private readonly IHttpClientFactory _clients;
    private readonly IConfiguration _configuration;
    private readonly ILogger<NodivraVersionService> _logger;

    public NodivraVersionService(
        NodivraDbContext database,
        NodivraApiClient api,
        IHttpClientFactory clients,
        IConfiguration configuration,
        ILogger<NodivraVersionService> logger)
    {
        _database = database;
        _api = api;
        _clients = clients;
        _configuration = configuration;
        _logger = logger;
    }

    // ==============================================
    // INSTALLED WEB VERSION
    // ==============================================

    public static string GetWebVersion()
    {
        var version =
            typeof(NodivraVersionService)
                .Assembly.GetName().Version;

        return FormatVersion(version);
    }

    private static string FormatVersion(Version? version)
    {
        return version is null
            ? "unknown"
            : $"{version.Major}.{version.Minor}." +
              $"{Math.Max(version.Build, 0)}";
    }

    // ==============================================
    // INSTALLED API VERSION
    // ==============================================

    public async Task<string?> GetApiVersionAsync(
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var client = await _api.CreateAsync();

            using var response = await client.GetAsync(
                "api/system/version",
                cancellationToken);

            if (!response.IsSuccessStatusCode)
                return null;

            var value = await response.Content
                .ReadFromJsonAsync<ApiVersionResult>(
                    cancellationToken: cancellationToken);

            return value?.Version;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Unable to retrieve NODIVRA API version.");

            return null;
        }
    }

    // ==============================================
    // INSTALLED AGENT VERSIONS
    // ==============================================

    public async Task<List<AgentVersionCount>>
        GetAgentVersionsAsync(
            CancellationToken cancellationToken = default)
    {
        var records = await _database.Devices
            .AsNoTracking()
            .Select(x => new
            {
                x.AgentVersion,
                x.LastSeenUtc
            })
            .ToListAsync(cancellationToken);

        var onlineSince =
            DateTimeOffset.UtcNow.AddMinutes(-5);

        return records
            .GroupBy(x =>
            {
                var version =
                    ParseVersion(x.AgentVersion);

                return version is null
                    ? "unknown"
                    : FormatVersion(version);
            })
            .Select(group => new AgentVersionCount
            {
                Version = group.Key,
                DeviceCount = group.Count(),
                OnlineCount = group.Count(
                    x => x.LastSeenUtc >= onlineSince)
            })
            .OrderByDescending(x =>
                ParseVersion(x.Version))
            .ToList();
    }

    // ==============================================
    // VERSION COMPARISON
    // ==============================================

    public static Version? ParseVersion(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        var text = value.Trim();

        if (text.StartsWith(
            "v",
            StringComparison.OrdinalIgnoreCase))
        {
            text = text[1..];
        }

        var suffix = text.IndexOfAny(['-', '+']);

        if (suffix >= 0)
            text = text[..suffix];

        if (!Version.TryParse(text, out var parsed))
            return null;

        return new Version(
            parsed.Major,
            parsed.Minor,
            Math.Max(parsed.Build, 0));
    }

    public static bool IsUpdateAvailable(
        string? installed,
        string? published)
    {
        var current = ParseVersion(installed);
        var latest = ParseVersion(published);

        return current is not null &&
               latest is not null &&
               latest.CompareTo(current) > 0;
    }

    // ==============================================
    // GITHUB RELEASES
    // ==============================================

    public async Task<GitHubVersionResult>
        GetGitHubVersionsAsync(
            CancellationToken cancellationToken = default)
    {
        var repository =
            _configuration["Versioning:GitHubRepository"];

        if (string.IsNullOrWhiteSpace(repository))
        {
            return new GitHubVersionResult
            {
                Status = "not_configured"
            };
        }

        var parts = repository.Split('/');

        if (parts.Length != 2 ||
            parts.Any(part =>
                string.IsNullOrWhiteSpace(part) ||
                part.Length > 100 ||
                !part.All(c =>
                    char.IsLetterOrDigit(c) ||
                    c is '-' or '_' or '.')))
        {
            return new GitHubVersionResult
            {
                Status = "invalid_configuration"
            };
        }

        try
        {
            using var client = _clients.CreateClient();

            client.Timeout = TimeSpan.FromSeconds(10);

            client.DefaultRequestHeaders.UserAgent.Add(
                new ProductInfoHeaderValue(
                    "Nodivra", "1.0"));

            client.DefaultRequestHeaders.Accept.Add(
                new MediaTypeWithQualityHeaderValue(
                    "application/vnd.github+json"));

            var url =
                "https://api.github.com/repos/" +
                $"{parts[0]}/{parts[1]}/releases?per_page=100";

            using var response =
                await client.GetAsync(url, cancellationToken);

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return new GitHubVersionResult
                {
                    Status = "repository_unavailable"
                };
            }

            if (!response.IsSuccessStatusCode)
            {
                return new GitHubVersionResult
                {
                    Status = "request_failed"
                };
            }

            var releases = await response.Content
                .ReadFromJsonAsync<List<GitHubRelease>>(
                    cancellationToken: cancellationToken)
                ?? [];

            return new GitHubVersionResult
            {
                Status = "ok",
                Agent = LatestFor(releases, "agent"),
                Api = LatestFor(releases, "api"),
                Web = LatestFor(releases, "web")
            };
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Unable to retrieve NODIVRA GitHub releases.");

            return new GitHubVersionResult
            {
                Status = "request_failed"
            };
        }
    }

    private static PublishedVersion? LatestFor(
        IEnumerable<GitHubRelease> releases,
        string component)
    {
        var prefix = component + "/v";

        return releases
            .Where(x => !x.Draft && !x.Prerelease)
            .Where(x => x.TagName.StartsWith(
                prefix,
                StringComparison.OrdinalIgnoreCase))
            .Select(x => new PublishedVersion
            {
                Version = x.TagName[prefix.Length..],
                Url = x.HtmlUrl
            })
            .Where(x => ParseVersion(x.Version) is not null)
            .OrderByDescending(x =>
                ParseVersion(x.Version))
            .FirstOrDefault();
    }

    // ==============================================
    // RESULT MODELS
    // ==============================================

    public sealed class AgentVersionCount
    {
        public string Version { get; set; } = "";
        public int DeviceCount { get; set; }
        public int OnlineCount { get; set; }
    }

    public sealed class PublishedVersion
    {
        public string Version { get; set; } = "";
        public string Url { get; set; } = "";
    }

    public sealed class GitHubVersionResult
    {
        public string Status { get; set; } = "";
        public PublishedVersion? Agent { get; set; }
        public PublishedVersion? Api { get; set; }
        public PublishedVersion? Web { get; set; }
    }

    private sealed class ApiVersionResult
    {
        public string Version { get; set; } = "";
    }

    private sealed class GitHubRelease
    {
        [JsonPropertyName("tag_name")]
        public string TagName { get; set; } = "";

        [JsonPropertyName("html_url")]
        public string HtmlUrl { get; set; } = "";

        [JsonPropertyName("draft")]
        public bool Draft { get; set; }

        [JsonPropertyName("prerelease")]
        public bool Prerelease { get; set; }
    }
}
