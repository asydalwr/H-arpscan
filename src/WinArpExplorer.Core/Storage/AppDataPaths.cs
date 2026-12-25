using WinArpExplorer.Core.Logging;

namespace WinArpExplorer.Core.Storage;

/// <summary>
/// Centralizes local application data paths under %LOCALAPPDATA%\H-arpscan
/// with safe copy-only migration from the legacy WinArpExplorer directory.
/// </summary>
public static class AppDataPaths
{
    private static readonly object MigrationLock = new();
    private static bool _migrationAttempted;

    public const string ProductFolderName = "H-arpscan";
    public const string LegacyFolderName = "WinArpExplorer";
    public const long MaxLegacyDbMigrationBytes = 128L * 1024 * 1024;

    public static string BaseDirectory
    {
        get
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(root))
                root = Path.GetTempPath();
            return Path.Combine(root, ProductFolderName);
        }
    }

    public static string LegacyDirectory
    {
        get
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(root))
                return string.Empty;
            return Path.Combine(root, LegacyFolderName);
        }
    }

    public static string SettingsFilePath => Path.Combine(BaseDirectory, "settings.json");
    public static string HistoryDbPath => Path.Combine(BaseDirectory, "h-arpscan.db");
    public static string OuiCachePath => Path.Combine(BaseDirectory, "oui.csv");
    public static string LogsDirectory => Path.Combine(BaseDirectory, "logs");

    public static bool ShouldMigrateLegacyDatabase(string legacyDbPath, long maxBytes = MaxLegacyDbMigrationBytes)
    {
        if (string.IsNullOrWhiteSpace(legacyDbPath) || maxBytes <= 0 || !File.Exists(legacyDbPath))
            return false;

        try
        {
            return new FileInfo(legacyDbPath).Length <= maxBytes;
        }
        catch
        {
            return false;
        }
    }

    public static void EnsureParentDirectory(string filePath)
    {
        string? dir = Path.GetDirectoryName(Path.GetFullPath(filePath));
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);
    }

    public static void WriteAllTextAtomic(string filePath, string content, System.Text.Encoding encoding)
    {
        EnsureParentDirectory(filePath);
        string fullPath = Path.GetFullPath(filePath);
        string tmpPath = $"{fullPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tmpPath, content, encoding);
            File.Move(tmpPath, fullPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(tmpPath))
                    File.Delete(tmpPath);
            }
            catch
            {
                // Ignore temp cleanup failure
            }
        }
    }

    public static async Task WriteAllTextAtomicAsync(string filePath, string content, System.Text.Encoding encoding, CancellationToken ct = default)
    {
        EnsureParentDirectory(filePath);
        string fullPath = Path.GetFullPath(filePath);
        string tmpPath = $"{fullPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            await File.WriteAllTextAsync(tmpPath, content, encoding, ct).ConfigureAwait(false);
            File.Move(tmpPath, fullPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(tmpPath))
                    File.Delete(tmpPath);
            }
            catch
            {
                // Ignore temp cleanup failure
            }
        }
    }

    /// <summary>
    /// Copies legacy WinArpExplorer data files to H-arpscan if the new files do not yet exist.
    /// The legacy folder is left untouched as a backup. Oversized legacy databases are skipped
    /// to avoid duplicating multi-gigabyte files on disk.
    /// </summary>
    public static void EnsureMigratedFromLegacy(IAppLogger? logger = null)
    {
        if (_migrationAttempted)
            return;

        lock (MigrationLock)
        {
            if (_migrationAttempted)
                return;
            _migrationAttempted = true;

            try
            {
                string legacy = LegacyDirectory;
                if (string.IsNullOrWhiteSpace(legacy) || !Directory.Exists(legacy))
                    return;

                Directory.CreateDirectory(BaseDirectory);

                CopyIfMissing(Path.Combine(legacy, "settings.json"), SettingsFilePath, logger);

                string legacyDb = Path.Combine(legacy, "winarp.db");
                if (File.Exists(legacyDb) && !File.Exists(HistoryDbPath))
                {
                    if (ShouldMigrateLegacyDatabase(legacyDb))
                    {
                        CopyIfMissing(legacyDb, HistoryDbPath, logger);
                        CopyIfMissing(legacyDb + "-wal", HistoryDbPath + "-wal", logger);
                        CopyIfMissing(legacyDb + "-shm", HistoryDbPath + "-shm", logger);
                    }
                    else
                    {
                        long sizeMb = new FileInfo(legacyDb).Length / (1024 * 1024);
                        logger?.Warn("Migration", $"Skipped copying oversized legacy 'winarp.db' ({sizeMb} MB > {MaxLegacyDbMigrationBytes / (1024 * 1024)} MB). Compact or remove '{legacyDb}' manually if no longer needed.");
                    }
                }

                CopyIfMissing(Path.Combine(legacy, "oui.csv"), OuiCachePath, logger);
            }
            catch (Exception ex)
            {
                logger?.Warn("Migration", "Legacy data migration encountered a non-fatal error.", ex);
            }
        }
    }

    private static void CopyIfMissing(string source, string destination, IAppLogger? logger)
    {
        if (!File.Exists(source) || File.Exists(destination))
            return;
        File.Copy(source, destination, overwrite: false);
        logger?.Info("Migration", $"Copied legacy file '{Path.GetFileName(source)}' to '{destination}'.");
    }
}
