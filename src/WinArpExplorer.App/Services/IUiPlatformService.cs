using WinArpExplorer.App.ViewModels;

namespace WinArpExplorer.App.Services;

public sealed class DeviceDetailsOptions
{
    public required DeviceItemViewModel Device { get; init; }
    public bool IsArabic { get; init; }
    public string TargetAdapterName { get; init; } = string.Empty;
    public string CurrentAdapterMac { get; init; } = string.Empty;
    public bool HasOriginalBackup { get; init; }
    public string OriginalBackupMac { get; init; } = string.Empty;
    public bool IsAdministrator { get; init; }
    public bool CanChangeMac { get; init; }
    public Action<string>? OnRequestApplyMac { get; init; }
    public Action? OnRequestRestoreOriginalMac { get; init; }
}

public interface IUiPlatformService
{
    void CopyToClipboard(string text);
    bool ConfirmAction(string title, string message);
    void ShowInfo(string title, string message);
    string? ShowSaveFileDialog(string title, string filter, string defaultFileName);
    string? ShowOpenFileDialog(string title, string filter);
    void OpenUrl(string url);
    bool RestartAsAdministrator(string? arguments = null);
    void ApplyThemeAndLanguage(bool isDarkTheme, bool isArabic);
    void ShowDeviceDetails(DeviceDetailsOptions options);
}
