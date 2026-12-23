using System.Diagnostics;
using System.Windows;
using Microsoft.Win32;
using WinArpExplorer.App.ViewModels;
using WinArpExplorer.App.Views;

namespace WinArpExplorer.App.Services;

public sealed class WpfUiPlatformService : IUiPlatformService
{
    public void CopyToClipboard(string text)
    {
        try
        {
            Clipboard.SetText(text ?? string.Empty);
        }
        catch
        {
            // Clipboard may be locked momentarily by another process
        }
    }

    public bool ConfirmAction(string title, string message)
    {
        return MessageBox.Show(message, title, MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes;
    }

    public void ShowInfo(string title, string message)
    {
        MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Information);
    }

    public string? ShowSaveFileDialog(string title, string filter, string defaultFileName)
    {
        var dlg = new SaveFileDialog
        {
            Title = title,
            Filter = filter,
            FileName = defaultFileName
        };
        return dlg.ShowDialog() == true ? dlg.FileName : null;
    }

    public string? ShowOpenFileDialog(string title, string filter)
    {
        var dlg = new OpenFileDialog
        {
            Title = title,
            Filter = filter
        };
        return dlg.ShowDialog() == true ? dlg.FileName : null;
    }

    public void OpenUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return;

        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = uri.AbsoluteUri,
                UseShellExecute = true
            });
        }
        catch
        {
            // Browser launch may fail in restricted environments
        }
    }

    public bool RestartAsAdministrator(string? arguments = null)
    {
        try
        {
            string? exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath)) return false;

            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            };
            if (!string.IsNullOrWhiteSpace(arguments))
            {
                psi.Arguments = arguments;
            }

            Process.Start(psi);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void ApplyThemeAndLanguage(bool isDarkTheme, bool isArabic)
    {
        if (Application.Current is null) return;

        var merged = Application.Current.Resources.MergedDictionaries;
        merged.Clear();

        string themeUri = isDarkTheme ? "Themes/DarkTheme.xaml" : "Themes/LightTheme.xaml";
        string langUri = isArabic ? "Resources/Strings.ar.xaml" : "Resources/Strings.en.xaml";

        merged.Add(new ResourceDictionary { Source = new Uri(themeUri, UriKind.Relative) });
        merged.Add(new ResourceDictionary { Source = new Uri(langUri, UriKind.Relative) });
    }

    public void ShowDeviceDetails(DeviceDetailsOptions options)
    {
        var win = new DeviceDetailsWindow(options)
        {
            Owner = Application.Current?.MainWindow
        };
        win.ShowDialog();
    }
}
