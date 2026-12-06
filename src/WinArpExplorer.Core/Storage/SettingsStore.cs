using System.Text.Json;
using System.Text.Json.Serialization;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;

namespace WinArpExplorer.Core.Storage;

public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _settingsPath;
    private readonly IAppLogger _logger;

    public SettingsStore(string? settingsPath = null, IAppLogger? logger = null)
    {
        _logger = logger ?? NullAppLogger.Instance;
        _settingsPath = settingsPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinArpExplorer",
            "settings.json");
    }

    public string SettingsPath => _settingsPath;

    public AppSettings Load()
    {
        try
        {
            if (!File.Exists(_settingsPath))
                return new AppSettings();

            string json = File.ReadAllText(_settingsPath);
            return JsonSerializer.Deserialize<AppSettings>(json, JsonOptions) ?? new AppSettings();
        }
        catch (Exception ex)
        {
            _logger.Warn("Settings", $"Failed loading settings from '{_settingsPath}', using defaults.", ex);
            return new AppSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_settingsPath)!);
        string json = JsonSerializer.Serialize(settings, JsonOptions);
        File.WriteAllText(_settingsPath, json);
    }

    public async Task ExportBackupAsync(AppSettings settings, string backupFilePath, CancellationToken ct = default)
    {
        string json = JsonSerializer.Serialize(settings, JsonOptions);
        await File.WriteAllTextAsync(backupFilePath, json, ct).ConfigureAwait(false);
    }

    public async Task<AppSettings> ImportBackupAsync(string backupFilePath, CancellationToken ct = default)
    {
        string json = await File.ReadAllTextAsync(backupFilePath, ct).ConfigureAwait(false);
        AppSettings? loaded = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
        if (loaded is null)
            throw new InvalidDataException("Invalid settings backup file.");
        Save(loaded);
        return loaded;
    }
}
