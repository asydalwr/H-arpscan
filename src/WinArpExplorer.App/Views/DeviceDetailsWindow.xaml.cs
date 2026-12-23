using System.Windows;
using WinArpExplorer.App.Services;
using WinArpExplorer.App.ViewModels;
using WinArpExplorer.Core.Networking;

namespace WinArpExplorer.App.Views;

public partial class DeviceDetailsWindow : Window
{
    private readonly DeviceDetailsOptions _options;
    private readonly DeviceItemViewModel _device;
    private string _selectedTargetMac;

    public DeviceDetailsWindow(DeviceDetailsOptions options)
    {
        InitializeComponent();
        _options = options;
        _device = options.Device;
        DataContext = _device;
        _selectedTargetMac = _device.Model.MacAddress;

        FlowDirection = options.IsArabic ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        Title = options.IsArabic ? $"تفاصيل الجهاز - {_device.IpAddress}" : $"Device Details - {_device.IpAddress}";

        CurrentMacText.Text = string.IsNullOrWhiteSpace(options.CurrentAdapterMac) ? "-" : options.CurrentAdapterMac;
        TargetMacText.Text = string.IsNullOrWhiteSpace(_selectedTargetMac) ? "-" : _selectedTargetMac;
        if (!string.IsNullOrWhiteSpace(options.TargetAdapterName))
        {
            CurrentAdapterLabel.Text = options.IsArabic
                ? $"MAC الحالي ({options.TargetAdapterName})"
                : $"CURRENT MAC ({options.TargetAdapterName})";
        }

        BackupBadge.Visibility = options.HasOriginalBackup ? Visibility.Visible : Visibility.Collapsed;
        ApplyMacBtn.IsEnabled = options.CanChangeMac && MacChangerService.TryNormalizeTargetMac(_selectedTargetMac, out _, out _, out _, out _);
        RandomLaaBtn.IsEnabled = options.CanChangeMac;
        RestoreMacBtn.IsEnabled = options.CanChangeMac && options.HasOriginalBackup;

        Rect workArea = SystemParameters.WorkArea;
        if (workArea.Width > 0 && workArea.Height > 0)
        {
            MaxWidth = workArea.Width * 0.92;
            MaxHeight = workArea.Height * 0.94;
            Width = Math.Min(Width, MaxWidth);
            Height = Math.Min(Height, MaxHeight);
        }
    }

    private void ApplyMac_Click(object sender, RoutedEventArgs e)
    {
        if (_options.OnRequestApplyMac is null) return;
        Close();
        _options.OnRequestApplyMac(_selectedTargetMac);
    }

    private void RandomLaa_Click(object sender, RoutedEventArgs e)
    {
        _selectedTargetMac = MacChangerService.GenerateRandomLocallyAdministeredMac();
        TargetMacText.Text = _selectedTargetMac;
        ApplyMacBtn.IsEnabled = _options.CanChangeMac;
    }

    private void RestoreMac_Click(object sender, RoutedEventArgs e)
    {
        if (_options.OnRequestRestoreOriginalMac is null) return;
        Close();
        _options.OnRequestRestoreOriginalMac();
    }

    private void CopyIp_Click(object sender, RoutedEventArgs e)
        => TryCopy(_device.IpAddress);

    private void CopyMac_Click(object sender, RoutedEventArgs e)
        => TryCopy(_device.MacDisplay);

    private static void TryCopy(string text)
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

    private void Close_Click(object sender, RoutedEventArgs e)
        => Close();
}
