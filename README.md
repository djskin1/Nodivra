# Nodivra

**Nodivra** is a .NET 10 monitoring and administration platform consisting of a web console, an API, and a Windows monitoring agent. The platform collects device information and provides a central place to manage users, permissions, monitoring data, and system settings.

> **Development status:** Nodivra is under active development. Features and deployment procedures may change. This repository is not yet a documented, production-ready distribution for third parties.

## Solution structure

| Project | Purpose |
| --- | --- |
| `Nodivra.Web` | Blazor-based administration and monitoring interface. |
| `Nodivra.Api` | Backend API, authentication, authorization, and agent heartbeat ingestion. |
| `Nodivra.Agent` | Windows worker service that collects inventory data and submits heartbeats. |
| `Nodivra.Infrastructure` | Database access, entities, repositories, and schema upgrades. |
| `Nodivra.Shared` | Shared contracts and data transfer models. |

The repository also contains `Nodivra.slnx`, `Directory.Build.props`, `scripts/bump-versions.ps1`, and `.github/workflows/nodivra-versions.yml`.

## Main capabilities

- **Device monitoring:** Windows inventory collection, recurring agent heartbeats, and device records.
- **Administration:** Local user management, roles, and permission-based access.
- **Account security:** Local authentication, multi-factor authentication, and passkey-related functionality under development.
- **Localization:** Dutch (`nl-NL`) and English (`en-US`) UI resources, with application-wide and personal language settings.
- **Version visibility:** Component version information and agent version counts per registered device; GitHub release checking is being developed for future update notifications.

## Requirements

- .NET **10 SDK**
- SQL Server or SQL Server Express, configured for the Nodivra database
- Windows for running the Windows inventory agent
- HTTPS for API access and passkey functionality
- Appropriate development credentials and configuration for the API and web application

## Get started (development)

1. Clone the repository and open `Nodivra.slnx` in Visual Studio, or use a terminal in the repository root.
2. Configure the SQL Server connection string and the required authentication/agent secrets for your environment. Review the project configuration and user secrets; do not commit credentials to Git.
3. Trust the local ASP.NET Core development certificate if needed:

   ```powershell
   dotnet dev-certs https --trust
   ```

4. Restore and build:

   ```powershell
   dotnet restore Nodivra.slnx
   dotnet build Nodivra.slnx --configuration Debug
   ```

5. Run the API and web console in separate terminals:

   ```powershell
   dotnet run --project Nodivra.Api
   dotnet run --project Nodivra.Web
   ```

6. Once the API is configured and reachable over HTTPS, run the Windows agent in your intended test environment:

   ```powershell
   dotnet run --project Nodivra.Agent
   ```

The agent's example API URL is configured in `Nodivra.Agent/appsettings.json`. Development URLs are examples only; use the actual HTTPS endpoint for your environment. Database initialization and schema upgrades depend on the existing application startup and setup paths.

## Central versioning

Agent, API, and Web have **independent product versions**, maintained centrally in the repository-root `Directory.Build.props`:

```xml
<NodivraAgentVersion>1.0.0</NodivraAgentVersion>
<NodivraApiVersion>1.1.0</NodivraApiVersion>
<NodivraWebVersion>1.1.0</NodivraWebVersion>
```

These values reflect the version registry at the time this README was written; consult `Directory.Build.props` for the latest values.

The `scripts/bump-versions.ps1` script evaluates file changes and updates affected components. The GitHub Actions workflow `.github/workflows/nodivra-versions.yml` runs on pushes to `master`, builds the solution, and attempts to commit updated version values back to the branch. Its success depends on GitHub Actions write permissions and branch rules.

The project uses a custom three-part version progression: `MAJOR.MINOR.PATCH`. When patch increments beyond `99`, minor increases and patch resets to `0`; when minor increments beyond `99`, major increases and minor/patch reset to `0`. Adding functional source files is generally treated as a minor change, while updating existing project files is generally a patch. This is a project-specific convention rather than strict semantic versioning.

To inspect the values resolved by MSBuild:

```powershell
dotnet msbuild Nodivra.Agent/Nodivra.Agent.csproj -getProperty:Version
dotnet msbuild Nodivra.Api/Nodivra.Api.csproj -getProperty:Version
dotnet msbuild Nodivra.Web/Nodivra.Web.csproj -getProperty:Version
```

## Releases and updates

The intended release-tag format is:

- `agent/vMAJOR.MINOR.PATCH`
- `api/vMAJOR.MINOR.PATCH`
- `web/vMAJOR.MINOR.PATCH`

A newer commit or incremented build version is **not** automatically an installable release. Update notices should be based on published releases and compatible, verified distribution packages. Secure, automatic agent updates and third-party deployment are future work; do not assume this repository currently provides an unattended update mechanism.

For privately hosted repositories, anonymous GitHub release requests may be unavailable. Production deployments will need an appropriately secured and accessible update source.

## Security and configuration

- Never commit SQL connection strings containing passwords, API signing keys, agent tokens, or other secrets.
- Keep API traffic over HTTPS and configure trusted certificates for deployment.
- Enforce permissions on the server, not only through visible UI controls.
- Use the existing database schema-upgrade mechanism for schema changes rather than manually modifying customer databases.

## Localization

UI translations live in:

- `Nodivra.Web/Resources/nl-NL.json`
- `Nodivra.Web/Resources/en-US.json`

New visible UI strings should be added to both files and accessed using the existing `UiText` / `@L["Translation.Key"]` mechanism. Application default language and user-specific language preferences are separate settings.

## Contributing

The project is actively evolving. Before proposing changes, verify the current solution structure, preserve existing authorization and localization patterns, and build the solution. Do not include credentials or generated build output in commits.

## License

No license terms are specified in this README. **Do not assume that the repository is open source or grants permission for redistribution.** Contact the repository owner for licensing and commercial-use terms.
