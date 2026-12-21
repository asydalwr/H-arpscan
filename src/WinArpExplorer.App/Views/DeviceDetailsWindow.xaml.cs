using System.Windows;
using WinArpExplorer.App.ViewModels;

namespace WinArpExplorer.App.Views;

public partial class DeviceDetailsWindow : Window
{
    private readonly DeviceItemViewModel _device;

    public DeviceDetailsWindow(DeviceItemViewModel device, bool isArabic)
    {
        InitializeComponent();
        _device = device;
        DataContext = device;
        FlowDirection = isArabic ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        Title = isArabic ? $"تفاصيل الجهاز - {device.IpAddress}" : $"Device Details - {device.IpAddress}";

        Rect workArea = SystemParameters.WorkArea;
        if (workArea.Width > 0 && workArea.Height > 0)
        {
            MaxWidth = workArea.Width * 0.92;
            MaxHeight = workArea.Height * 0.92;
            Width = Math.Min(Width, MaxWidth);
            Height = Math.Min(Height, MaxHeight);
        }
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
