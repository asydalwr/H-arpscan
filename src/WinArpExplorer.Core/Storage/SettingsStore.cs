using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;
using WinArpExplorer.Core.Networking;

namespace WinArpExplorer.Core.Storage;

public sealed class SettingsStore
{
    private const int MaxBackupBytes = 2 * 1024 * 1024; // 2 MB safety cap
    public const int MaxFavoriteMacs = 500;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _settingsPath;
    private readonly IAppLogger _logger;
    private readonly object _fileLock = new();

    public SettingsStore(string? settingsPath = null, IAppLogger? logger = null)
    {
        _logger = logger ?? NullAppLogger.Instance;
        if (settingsPath is null)
        {
            AppDataPaths.EnsureMigratedFromLegacy(_logger);
            _settingsPath = AppDataPaths.SettingsFilePath;
        }
        else
        {
            _settingsPath = settingsPath;
        }
    }

    public string SettingsPath => _settingsPath;

    public AppSettings Load()
    {
        lock (_fileLock)
        {
            try
            {
                if (!File.Exists(_settingsPath))
                    return new AppSettings();

                string json = File.ReadAllText(_settingsPath);
                AppSettings loaded = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions) ?? new AppSettings();
                return NormalizeSettings(loaded);
            }
            catch (Exception ex)
            {
                _logger.Warn("Settings", $"Failed loading settings from '{_settingsPath}', using defaults.", ex);
                return new AppSettings();
            }
        }
    }

    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        AppSettings normalized = NormalizeSettings(settings);
        string json = JsonSerializer.Serialize(normalized, JsonOptions);
        lock (_fileLock)
        {
            AppDataPaths.WriteAllTextAtomic(_settingsPath, json, new UTF8Encoding(false));
        }
    }

    public async Task ExportBackupAsync(AppSettings settings, string backupFilePath, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        AppSettings normalized = NormalizeSettings(settings);
        string json = JsonSerializer.Serialize(normalized, JsonOptions);
        await AppDataPaths.WriteAllTextAtomicAsync(backupFilePath, json, new UTF8Encoding(false), ct).ConfigureAwait(false);
    }

    public async Task<AppSettings> ImportBackupAsync(string backupFilePath, CancellationToken ct = default)
    {
        var fi = new FileInfo(backupFilePath);
        if (!fi.Exists)
            throw new FileNotFoundException("Settings backup file not found.", backupFilePath);
        if (fi.Length > MaxBackupBytes)
            throw new InvalidDataException("Settings backup file exceeds the maximum allowed size (2 MB).");

        string json = await File.ReadAllTextAsync(backupFilePath, ct).ConfigureAwait(false);
        AppSettings? loaded = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
        if (loaded is null)
            throw new InvalidDataException("Invalid settings backup file.");

        AppSettings normalized = NormalizeSettings(loaded);
        Save(normalized);
        return normalized;
    }

    public static AppSettings NormalizeSettings(AppSettings settings)
    {
        settings.Language = string.Equals(settings.Language, "en", StringComparison.OrdinalIgnoreCase) ? "en" : "ar";
        settings.Theme = string.Equals(settings.Theme, "Light", StringComparison.OrdinalIgnoreCase) ? "Light" : "Dark";
        settings.DefaultTimeoutMs = Math.Clamp(settings.DefaultTimeoutMs, 100, 10000);
        settings.DefaultRetries = Math.Clamp(settings.DefaultRetries, 1, 5);
        settings.DefaultPacketsPerSecond = Math.Clamp(settings.DefaultPacketsPerSecond, 5, 2000);
        settings.LargeRangeWarningThreshold = Math.Clamp(settings.LargeRangeWarningThreshold, 16, 65536);
        settings.MaxAllowedHosts = Math.Clamp(settings.MaxAllowedHosts, 1, 65536);
        settings.MaxHistorySessions = Math.Clamp(settings.MaxHistorySessions, 0, 1000);
        settings.OriginalMacBackups = settings.OriginalMacBackups is null
            ? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(settings.OriginalMacBackups, StringComparer.OrdinalIgnoreCase);

        var normalizedFavs = new List<FavoriteMacEntry>();
        var seenMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (settings.FavoriteMacs is not null)
        {
            foreach (FavoriteMacEntry entry in settings.FavoriteMacs)
            {
                if (normalizedFavs.Count >= MaxFavoriteMacs || entry is null)
                    break;
                if (!MacChangerService.TryNormalizeTargetMac(entry.MacAddress, out _, out _, out string formattedMac, out _))
                    continue;
                if (!seenMacs.Add(formattedMac))
                    continue;

                normalizedFavs.Add(new FavoriteMacEntry
                {
                    MacAddress = formattedMac,
                    Label = SanitizeLabel(entry.Label, 80),
                    Vendor = SanitizeLabel(entry.Vendor, 80),
                    SavedAtUtc = entry.SavedAtUtc == default ? DateTimeOffset.UtcNow : entry.SavedAtUtc
                });
            }
        }
        settings.FavoriteMacs = normalizedFavs;

        settings.SavedProfiles ??= new List<ScanProfile>();
        foreach (ScanProfile p in settings.SavedProfiles)
        {
            p.TimeoutMs = Math.Clamp(p.TimeoutMs, 100, 10000);
            p.Retries = Math.Clamp(p.Retries, 1, 5);
            p.PacketsPerSecond = Math.Clamp(p.PacketsPerSecond, 5, 2000);
        }
        return settings;
    }

    private static string SanitizeLabel(string? value, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(value))
            return string.Empty;
        string cleaned = value.Replace("\r", " ").Replace("\n", " ").Trim();
        return cleaned.Length > maxLen ? cleaned[..maxLen] : cleaned;
    }
}
