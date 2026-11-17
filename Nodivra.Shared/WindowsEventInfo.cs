namespace Nodivra.Shared;

public sealed class WindowsEventInfo
{
    public string LogName { get; set; } = "";
    public string Level { get; set; } = "";
    public int EventId { get; set; }
    public long? RecordId { get; set; }
    public string Source { get; set; } = "";
    public DateTimeOffset? TimeCreatedUtc { get; set; }
    public string Message { get; set; } = "";
}
