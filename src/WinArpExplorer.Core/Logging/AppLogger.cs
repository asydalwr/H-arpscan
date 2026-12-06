using System.Collections.Concurrent;

namespace WinArpExplorer.Core.Logging;

public enum LogSeverity
{
    Debug,
    Info,
    Warning,
    Error
}

public sealed record LogEntry(
    DateTimeOffset TimestampUtc,
    LogSeverity Severity,
    string Category,
    string Message,
    string? ExceptionDetails = null);

public interface IAppLogger
{
    event Action<LogEntry>? EntryLogged;
    IReadOnlyList<LogEntry> GetRecentEntries(int maxCount = 200);
    void Log(LogSeverity severity, string category, string message, Exception? ex = null);
    void Debug(string category, string message) => Log(LogSeverity.Debug, category, message);
    void Info(string category, string message) => Log(LogSeverity.Info, category, message);
    void Warn(string category, string message, Exception? ex = null) => Log(LogSeverity.Warning, category, message, ex);
    void Error(string category, string message, Exception? ex = null) => Log(LogSeverity.Error, category, message, ex);
}

public sealed class FileAppLogger : IAppLogger
{
    private readonly string _logDirectory;
    private readonly object _fileLock = new();
    private readonly ConcurrentQueue<LogEntry> _recent = new();
    private const int MaxInMemoryEntries = 500;

    public event Action<LogEntry>? EntryLogged;

    public FileAppLogger(string? logDirectory = null)
    {
        _logDirectory = logDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinArpExplorer",
            "logs");
        Directory.CreateDirectory(_logDirectory);
    }

    public string LogDirectory => _logDirectory;

    public IReadOnlyList<LogEntry> GetRecentEntries(int maxCount = 200)
        => _recent.Reverse().Take(maxCount).Reverse().ToList();

    public void Log(LogSeverity severity, string category, string message, Exception? ex = null)
    {
        var entry = new LogEntry(
            DateTimeOffset.UtcNow,
            severity,
            category,
            message,
            ex?.ToString());

        _recent.Enqueue(entry);
        while (_recent.Count > MaxInMemoryEntries && _recent.TryDequeue(out _))
        {
        }

        try
        {
            string fileName = $"winarp-{DateTime.UtcNow:yyyyMMdd}.log";
            string filePath = Path.Combine(_logDirectory, fileName);
            string line = ex is null
                ? $"[{entry.TimestampUtc:O}] [{severity}] [{category}] {message}{Environment.NewLine}"
                : $"[{entry.TimestampUtc:O}] [{severity}] [{category}] {message}{Environment.NewLine}{ex}{Environment.NewLine}";

            lock (_fileLock)
            {
                File.AppendAllText(filePath, line);
            }
        }
        catch
        {
            // Never crash the scanner or UI if disk logging fails.
        }

        EntryLogged?.Invoke(entry);
    }
}

public sealed class NullAppLogger : IAppLogger
{
    public static readonly NullAppLogger Instance = new();
    public event Action<LogEntry>? EntryLogged { add { } remove { } }
    public IReadOnlyList<LogEntry> GetRecentEntries(int maxCount = 200) => Array.Empty<LogEntry>();
    public void Log(LogSeverity severity, string category, string message, Exception? ex = null) { }
}
