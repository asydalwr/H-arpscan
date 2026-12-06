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
    }

    private void CopyIp_Click(object sender, RoutedEventArgs e)
        => Clipboard.SetText(_device.IpAddress);

    private void CopyMac_Click(object sender, RoutedEventArgs e)
        => Clipboard.SetText(_device.MacDisplay);

    private void Close_Click(object sender, RoutedEventArgs e)
        => Close();
}
