
using System.Diagnostics.Eventing.Reader;
using Nodivra.Shared;

namespace Nodivra.Agent;

public static class WindowsEventLogReader
{
    private static readonly object CacheLock = new();

    private static DateTimeOffset lastReadUtc =
        DateTimeOffset.MinValue;

    private static List<WindowsEventInfo> cachedEvents = [];

    private static string cachedStatus = "NotCollected";

    private const int MaximumPerLog = 25;

    private static readonly TimeSpan RefreshInterval =
        TimeSpan.FromMinutes(5);

    // Windows Event Log XPath:
    // Critical = 1, Error = 2, Warning = 3
    // Uitsluitend gebeurtenissen uit de laatste 24 uur.
    private const string EventQuery =
        "*[System[(Level=1 or Level=2 or Level=3) " +
        "and TimeCreated[timediff(@SystemTime) <= 86400000]]]";

    public static void ReadInto(
        DeviceExtendedInventory info,
        ILogger logger)
    {
        if (!OperatingSystem.IsWindows())
        {
            info.WindowsEventsStatus = "Unavailable";
            return;
        }

        lock (CacheLock)
        {
            var now = DateTimeOffset.UtcNow;

            if (lastReadUtc == DateTimeOffset.MinValue ||
                now - lastReadUtc >= RefreshInterval)
            {
                RefreshCache(logger, now);
            }

            info.WindowsEvents =
                new List<WindowsEventInfo>(cachedEvents);

            info.WindowsEventsReadUtc = lastReadUtc;

            info.WindowsEventsStatus = cachedStatus;
        }
    }

    private static void RefreshCache(
        ILogger logger,
        DateTimeOffset now)
    {
        var collected = new List<WindowsEventInfo>();

        int successfulLogs = 0;

        foreach (var logName in new[] { "System", "Application" })
        {
            try
            {
                var query = new EventLogQuery(
                    logName,
                    PathType.LogName,
                    EventQuery)
                {
                    ReverseDirection = true
                };

                using var reader = new EventLogReader(query);

                for (int i = 0; i < MaximumPerLog; i++)
                {
                    using var record = reader.ReadEvent();

                    if (record is null)
                        break;

                    if (record.Level is not (1 or 2 or 3))
                        continue;

                    string message;

                    try
                    {
                        message = record.FormatDescription() ?? "";
                    }
                    catch (Exception)
                    {
                        message = "";
                    }

                    // Voorkom te grote heartbeatberichten.
                    if (message.Length > 2000)
                    {
                        message = message[..2000] + "...";
                    }

                    DateTimeOffset? eventTime = null;

                    if (record.TimeCreated is DateTime time)
                    {
                        eventTime = new DateTimeOffset(
                            time.ToUniversalTime());
                    }

                    collected.Add(new WindowsEventInfo
                    {
                        LogName = logName,

                        Level = record.Level switch
                        {
                            1 => "Critical",
                            2 => "Error",
                            3 => "Warning",
                            _ => "Unknown"
                        },

                        EventId = record.Id,
                        RecordId = record.RecordId,
                        Source = record.ProviderName ?? "",
                        TimeCreatedUtc = eventTime,
                        Message = message
                    });
                }

                successfulLogs++;
            }
            catch (Exception ex)
            {
                logger.LogWarning(
                    ex,
                    "NODIVRA cannot read Windows Event Log {LogName}",
                    logName);
            }
        }

        cachedEvents = collected
            .OrderByDescending(e => e.TimeCreatedUtc)
            .Take(50)
            .ToList();

        cachedStatus = successfulLogs switch
        {
            2 => "Ok",
            1 => "Partial",
            _ => "Unavailable"
        };

        lastReadUtc = now;

        logger.LogInformation(
            "Windows Event Logs: {Count} events, status {Status}",
            cachedEvents.Count,
            cachedStatus);
    }
}
