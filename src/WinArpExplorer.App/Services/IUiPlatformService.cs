using WinArpExplorer.App.ViewModels;

namespace WinArpExplorer.App.Services;

public interface IUiPlatformService
{
    void CopyToClipboard(string text);
    bool ConfirmAction(string title, string message);
    void ShowInfo(string title, string message);
    string? ShowSaveFileDialog(string title, string filter, string defaultFileName);
    string? ShowOpenFileDialog(string title, string filter);
    void OpenUrl(string url);
    bool RestartAsAdministrator();
    void ApplyThemeAndLanguage(bool isDarkTheme, bool isArabic);
    void ShowDeviceDetails(DeviceItemViewModel device, bool isArabic);
}
