using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

using Microsoft.EntityFrameworkCore;

using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;
using Nodivra.Infrastructure.Security;

namespace Nodivra.Web.Security;

public sealed record AgentKeyInfo(
    Guid Id,
    string Name,
    DateTimeOffset CreatedUtc,
    DateTimeOffset? RevokedUtc,
    string? ComputerName);

public sealed record AvailableDeviceInfo(
    Guid Id,
    string ComputerName);

public sealed record IssuedAgentKey(
    Guid Id,
    string Token);

public sealed class NodivraAgentKeyService
{
    private readonly IServiceScopeFactory _scopes;
    private readonly NodivraAccessService _access;

    public NodivraAgentKeyService(
        IServiceScopeFactory scopes,
        NodivraAccessService access)
    {
        _scopes = scopes;
        _access = access;
    }

    // ==============================================
    // AUTHORIZATION
    // ==============================================

    private async Task EnsureAdministratorAsync(
        ClaimsPrincipal principal)
    {
        var access =
            await _access.GetAccessAsync(principal);

        if (!access.IsAdministrator)
        {
            throw new UnauthorizedAccessException(
                "Administrator required.");
        }
    }

    // ==============================================
    // LIST AGENT CREDENTIALS
    // ==============================================

    public async Task<IReadOnlyList<AgentKeyInfo>> ListAsync(
        ClaimsPrincipal principal)
    {
        await EnsureAdministratorAsync(principal);

        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var credentials = await db.AgentCredentials
            .AsNoTracking()
            .OrderBy(x => x.Name)
            .ToListAsync();

        var linkedDevices = await db.Devices
            .AsNoTracking()
            .Where(x => x.AgentId != null)
            .Select(x => new
            {
                x.AgentId,
                x.ComputerName
            })
            .ToListAsync();

        return credentials.Select(agent =>
            new AgentKeyInfo(
                agent.Id,
                agent.Name,
                agent.CreatedUtc,
                agent.RevokedUtc,
                linkedDevices
                    .FirstOrDefault(x => x.AgentId == agent.Id)
                    ?.ComputerName))
            .ToArray();
    }

    // ==============================================
    // LIST EXISTING UNLINKED DEVICES
    // ==============================================

    public async Task<IReadOnlyList<AvailableDeviceInfo>>
        ListUnlinkedDevicesAsync(
            ClaimsPrincipal principal)
    {
        await EnsureAdministratorAsync(principal);

        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        return await db.Devices
            .AsNoTracking()
            .Where(x => x.AgentId == null)
            .OrderBy(x => x.ComputerName)
            .Select(x => new AvailableDeviceInfo(
                x.Id,
                x.ComputerName))
            .ToListAsync();
    }

    // ==============================================
    // CREATE UNIQUE AGENT TOKEN
    // ==============================================

    public async Task<IssuedAgentKey> CreateAsync(
        ClaimsPrincipal principal,
        string name)
    {
        await EnsureAdministratorAsync(principal);

        name = (name ?? "").Trim();

        if (name.Length is < 2 or > 100)
        {
            throw new ArgumentException(
                "De agentnaam moet 2 tot 100 tekens bevatten.");
        }

        var token = Convert.ToHexString(
            RandomNumberGenerator.GetBytes(32));

        var tokenHash = Convert.ToHexString(
            SHA256.HashData(
                Encoding.ASCII.GetBytes(token)));

        var record = new NodivraAgentCredentialRecord
        {
            Name = name,
            TokenHash = tokenHash,
            CreatedUtc = DateTimeOffset.UtcNow
        };

        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        db.AgentCredentials.Add(record);

        await db.SaveChangesAsync();

        // Alleen de hash staat in de database.
        // De sleutel wordt één keer teruggegeven.
        return new IssuedAgentKey(
            record.Id,
            token);
    }

    // ==============================================
    // BIND EXISTING DEVICE TO REGISTERED AGENT
    // ==============================================

    public async Task<bool> BindExistingDeviceAsync(
        ClaimsPrincipal principal,
        Guid agentId,
        Guid deviceId)
    {
        await EnsureAdministratorAsync(principal);

        if (agentId == Guid.Empty ||
            deviceId == Guid.Empty)
        {
            return false;
        }

        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        // Alleen actieve agents kunnen gekoppeld worden.
        var activeAgent = await db.AgentCredentials
            .AnyAsync(x =>
                x.Id == agentId &&
                x.RevokedUtc == null);

        if (!activeAgent)
        {
            return false;
        }

        // Een agent mag slechts aan één apparaatrecord
        // gekoppeld zijn.
        var alreadyLinked = await db.Devices
            .AnyAsync(x => x.AgentId == agentId);

        if (alreadyLinked)
        {
            return false;
        }

        // Alleen een nog niet gekoppeld apparaat aanpassen.
        // Geen claim op basis van uitsluitend computernaam.
        var updated = await db.Devices
            .Where(x =>
                x.Id == deviceId &&
                x.AgentId == null)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(
                    x => x.AgentId,
                    (Guid?)agentId));

        return updated == 1;
    }

    // ==============================================
    // REVOKE AGENT
    // ==============================================

    public async Task<bool> RevokeAsync(
        ClaimsPrincipal principal,
        Guid agentId)
    {
        await EnsureAdministratorAsync(principal);

        using var scope = _scopes.CreateScope();

        var db = scope.ServiceProvider
            .GetRequiredService<NodivraDbContext>();

        var agent = await db.AgentCredentials
            .SingleOrDefaultAsync(x => x.Id == agentId);

        if (agent is null)
        {
            return false;
        }

        if (agent.RevokedUtc is null)
        {
            agent.RevokedUtc = DateTimeOffset.UtcNow;

            await db.SaveChangesAsync();
        }

        return true;
    }
}