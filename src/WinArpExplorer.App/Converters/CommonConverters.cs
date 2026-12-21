using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using WinArpExplorer.Core.Models;

namespace WinArpExplorer.App.Converters;

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool b = value is bool flag && flag;
        if (parameter is string p && p.Equals("Invert", StringComparison.OrdinalIgnoreCase))
            b = !b;
        return b ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => value is Visibility v && v == Visibility.Visible;
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => value is bool b && !b;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => value is bool b && !b;
}

public sealed class EnumEqualsBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is null || parameter is null) return false;
        return string.Equals(value.ToString(), parameter.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is bool b && b && parameter is string s && Enum.TryParse(targetType, s, true, out object? parsed))
            return parsed;
        return Binding.DoNothing;
    }
}

public sealed class EnumEqualsVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is null || parameter is null) return Visibility.Collapsed;
        return string.Equals(value.ToString(), parameter.ToString(), StringComparison.OrdinalIgnoreCase)
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class StringNotEmptyToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        => string.IsNullOrWhiteSpace(value as string) ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class DeviceStatusToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        DeviceStatus status = value is DeviceStatus ds ? ds : DeviceStatus.Online;
        string key = status switch
        {
            DeviceStatus.Conflict => "DangerBrush",
            DeviceStatus.New => "AccentBrush",
            DeviceStatus.Disappeared => "WarningBrush",
            _ => "SuccessBrush"
        };
        return Application.Current?.TryFindResource(key) as Brush ?? Brushes.Gray;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class BoolToSuitabilityBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool ok = value is bool b && b;
        string key = ok ? "SuccessBrush" : "DangerBrush";
        return Application.Current?.TryFindResource(key) as Brush ?? (ok ? Brushes.Green : Brushes.Red);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class DeviceStatusToBgBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        DeviceStatus status = value is DeviceStatus ds ? ds : DeviceStatus.Online;
        string key = status switch
        {
            DeviceStatus.Conflict => "DangerBgBrush",
            DeviceStatus.New => "InfoBgBrush",
            DeviceStatus.Disappeared => "WarningBgBrush",
            _ => "SuccessBgBrush"
        };
        return Application.Current?.TryFindResource(key) as Brush ?? Brushes.Transparent;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class DeviceStatusToFgBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        DeviceStatus status = value is DeviceStatus ds ? ds : DeviceStatus.Online;
        string key = status switch
        {
            DeviceStatus.Conflict => "DangerFgBrush",
            DeviceStatus.New => "InfoFgBrush",
            DeviceStatus.Disappeared => "WarningFgBrush",
            _ => "SuccessFgBrush"
        };
        return Application.Current?.TryFindResource(key) as Brush ?? Brushes.Gray;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class BoolToSuitabilityBgBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool ok = value is bool b && b;
        string key = ok ? "SuccessBgBrush" : "DangerBgBrush";
        return Application.Current?.TryFindResource(key) as Brush ?? Brushes.Transparent;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}

public sealed class BoolToSuitabilityFgBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        bool ok = value is bool b && b;
        string key = ok ? "SuccessFgBrush" : "DangerFgBrush";
        return Application.Current?.TryFindResource(key) as Brush ?? (ok ? Brushes.Green : Brushes.Red);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        => Binding.DoNothing;
}
