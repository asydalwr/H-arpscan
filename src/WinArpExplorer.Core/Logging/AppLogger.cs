using System.Collections.Concurrent;
using WinArpExplorer.Core.Storage;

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
    private const long MaxSingleLogBytes = 10 * 1024 * 1024;
    private const int MaxLogAgeDays = 14;
    private DateTime _lastPruneUtc = DateTime.MinValue;

    public event Action<LogEntry>? EntryLogged;

    public FileAppLogger(string? logDirectory = null)
    {
        _logDirectory = logDirectory ?? AppDataPaths.LogsDirectory;
        Directory.CreateDirectory(_logDirectory);
        PruneOldLogsIfDue();
    }

    public string LogDirectory => _logDirectory;

    public IReadOnlyList<LogEntry> GetRecentEntries(int maxCount = 200)
        => _recent.Reverse().Take(maxCount).Reverse().ToList();

    public void Log(LogSeverity severity, string category, string message, Exception? ex = null)
    {
        string safeCategory = SanitizeLogField(category);
        string safeMessage = SanitizeLogField(message);

        var entry = new LogEntry(
            DateTimeOffset.UtcNow,
            severity,
            safeCategory,
            safeMessage,
            ex?.ToString());

        _recent.Enqueue(entry);
        while (_recent.Count > MaxInMemoryEntries && _recent.TryDequeue(out _))
        {
        }

        try
        {
            lock (_fileLock)
            {
                PruneOldLogsIfDue();
                string filePath = GetActiveLogPath();
                string line = ex is null
                    ? $"[{entry.TimestampUtc:O}] [{severity}] [{safeCategory}] {safeMessage}{Environment.NewLine}"
                    : $"[{entry.TimestampUtc:O}] [{severity}] [{safeCategory}] {safeMessage}{Environment.NewLine}{ex}{Environment.NewLine}";
                File.AppendAllText(filePath, line);
            }
        }
        catch
        {
            // Never crash the scanner or UI if disk logging fails.
        }

        Action<LogEntry>? handler = EntryLogged;
        if (handler is not null)
        {
            try
            {
                handler(entry);
            }
            catch
            {
                // A faulty UI subscriber must never crash the logger caller.
            }
        }
    }

    private string GetActiveLogPath()
    {
        string baseName = $"h-arpscan-{DateTime.UtcNow:yyyyMMdd}";
        string primary = Path.Combine(_logDirectory, baseName + ".log");
        if (!File.Exists(primary) || new FileInfo(primary).Length < MaxSingleLogBytes)
            return primary;

        for (int i = 1; i < 100; i++)
        {
            string rolled = Path.Combine(_logDirectory, $"{baseName}-{i}.log");
            if (!File.Exists(rolled) || new FileInfo(rolled).Length < MaxSingleLogBytes)
                return rolled;
        }
        return primary;
    }

    private void PruneOldLogsIfDue()
    {
        if ((DateTime.UtcNow - _lastPruneUtc).TotalHours < 6)
            return;
        _lastPruneUtc = DateTime.UtcNow;

        try
        {
            DateTime cutoff = DateTime.UtcNow.AddDays(-MaxLogAgeDays);
            foreach (string file in Directory.EnumerateFiles(_logDirectory, "*.log"))
            {
                if (File.GetLastWriteTimeUtc(file) < cutoff)
                    File.Delete(file);
            }
        }
        catch
        {
            // Ignore pruning errors
        }
    }

    private static string SanitizeLogField(string? value)
        => string.IsNullOrEmpty(value)
            ? string.Empty
            : value.Replace("\r", "\\r").Replace("\n", "\\n");
}

public sealed class NullAppLogger : IAppLogger
{
    public static readonly NullAppLogger Instance = new();
    public event Action<LogEntry>? EntryLogged { add { } remove { } }
    public IReadOnlyList<LogEntry> GetRecentEntries(int maxCount = 200) => Array.Empty<LogEntry>();
    public void Log(LogSeverity severity, string category, string message, Exception? ex = null) { }
}
