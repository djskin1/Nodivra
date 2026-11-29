
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Nodivra.Infrastructure.Data;
using Nodivra.Infrastructure.Entities;

namespace Nodivra.Infrastructure.Security;

public sealed class NodivraAuditService
{
    private readonly NodivraDbContext _database;

    public NodivraAuditService(NodivraDbContext database)
    {
        _database = database;
    }

    // ==============================================
    // WRITE EVENT
    // ==============================================

    public async Task WriteAsync(
        ClaimsPrincipal? actor,
        string eventCode,
        string outcome,
        string? targetType = null,
        string? targetId = null,
        string? ipAddress = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(eventCode) ||
            eventCode.Length > 100)
        {
            throw new ArgumentException(
                "Invalid audit event code.",
                nameof(eventCode));
        }

        if (outcome is not ("Success" or "Failed" or "Denied"))
        {
            throw new ArgumentException(
                "Invalid audit outcome.",
                nameof(outcome));
        }

        Guid? userId = null;
        string? actorName = null;

        if (actor?.Identity?.IsAuthenticated == true)
        {
            var identifier =
                actor.FindFirstValue(ClaimTypes.NameIdentifier)
                ?? actor.FindFirstValue("sub");

            if (Guid.TryParse(identifier, out var id) &&
                id != Guid.Empty)
            {
                userId = id;

                actorName = actor.Identity.Name;
            }
        }

        var record = new SecurityAuditEventRecord
        {
            Id = Guid.NewGuid(),
            OccurredUtc = DateTimeOffset.UtcNow,
            ActorUserId = userId,
            ActorName = Limit(actorName, 100),
            EventCode = eventCode,
            Outcome = outcome,
            TargetType = Limit(targetType, 50),
            TargetId = Limit(targetId, 100),
            IpAddress = Limit(ipAddress, 64)
        };

        // Execute SQL independently of other tracked changes.
        // If a transaction exists on this DbContext,
        // EF Core automatically uses that transaction.

        await _database.Database.ExecuteSqlInterpolatedAsync(
            $"""
            INSERT INTO [dbo].[SecurityAuditEvents]
            (
                [Id],
                [OccurredUtc],
                [ActorUserId],
                [ActorName],
                [EventCode],
                [Outcome],
                [TargetType],
                [TargetId],
                [IpAddress]
            )
            VALUES
            (
                {record.Id},
                {record.OccurredUtc},
                {record.ActorUserId},
                {record.ActorName},
                {record.EventCode},
                {record.Outcome},
                {record.TargetType},
                {record.TargetId},
                {record.IpAddress}
            );
            """,
            cancellationToken);
    }

    // ==============================================
    // READ EVENTS
    // ==============================================

    public async Task<List<SecurityAuditEventRecord>>
        GetEventsAsync(
            string? search,
            string? outcome,
            int days,
            CancellationToken cancellationToken = default)
    {
        days = Math.Clamp(days, 1, 365);

        var since = DateTimeOffset.UtcNow.AddDays(-days);

        var query = _database.SecurityAuditEvents
            .AsNoTracking()
            .Where(x => x.OccurredUtc >= since);

        if (outcome is "Success" or "Failed" or "Denied")
        {
            query = query.Where(x => x.Outcome == outcome);
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();

            query = query.Where(x =>
                x.EventCode.Contains(term) ||
                (x.ActorName != null &&
                 x.ActorName.Contains(term)) ||
                (x.TargetId != null &&
                 x.TargetId.Contains(term)));
        }

        return await query
            .OrderByDescending(x => x.OccurredUtc)
            .ThenByDescending(x => x.Id)
            .Take(250)
            .ToListAsync(cancellationToken);
    }

    // ==============================================
    // DASHBOARD COUNTERS
    // ==============================================

    public async Task<SecurityAuditSummary>
        GetSummaryAsync(
            CancellationToken cancellationToken = default)
    {
        var last24Hours =
            DateTimeOffset.UtcNow.AddHours(-24);

        var activeUsers = await _database.Users
            .AsNoTracking()
            .CountAsync(x => x.IsActive, cancellationToken);

        var mfaEnabled = await _database.UserMfa
            .AsNoTracking()
            .CountAsync(
                x => x.EnabledUtc != null,
                cancellationToken);

        var passkeyUsers = await _database.UserPasskeys
            .AsNoTracking()
            .Select(x => x.UserId)
            .Distinct()
            .CountAsync(cancellationToken);

        var failedLogins =
            await _database.SecurityAuditEvents
                .AsNoTracking()
                .CountAsync(
                    x => x.OccurredUtc >= last24Hours &&
                         x.EventCode == "Auth.LoginFailed",
                    cancellationToken);

        return new SecurityAuditSummary(
            activeUsers,
            mfaEnabled,
            passkeyUsers,
            failedLogins);
    }

    private static string? Limit(
        string? value,
        int maximumLength)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        value = value.Trim();

        return value.Length <= maximumLength
            ? value
            : value[..maximumLength];
    }
}

public sealed record SecurityAuditSummary(
    int ActiveUsers,
    int MfaEnabled,
    int PasskeyUsers,
    int FailedLogins24Hours);
