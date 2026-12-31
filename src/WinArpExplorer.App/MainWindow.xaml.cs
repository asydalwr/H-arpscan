using System.Windows;
using System.Windows.Input;
using WinArpExplorer.App.ViewModels;

namespace WinArpExplorer.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        _viewModel = viewModel;
        DataContext = viewModel;
        FitToScreenWorkArea();
    }

    private void FitToScreenWorkArea()
    {
        Rect workArea = SystemParameters.WorkArea;
        if (workArea.Width <= 0 || workArea.Height <= 0)
            return;

        MinWidth = Math.Min(820, workArea.Width * 0.92);
        MinHeight = Math.Min(560, workArea.Height * 0.90);

        if (workArea.Width <= 1100 || workArea.Height <= 680)
        {
            Width = Math.Max(MinWidth, workArea.Width * 0.96);
            Height = Math.Max(MinHeight, workArea.Height * 0.96);
            WindowState = WindowState.Maximized;
        }
        else
        {
            Width = Math.Min(1280, Math.Max(MinWidth, workArea.Width * 0.88));
            Height = Math.Min(820, Math.Max(MinHeight, workArea.Height * 0.88));
        }

        Left = workArea.Left + Math.Max(0, (workArea.Width - Width) / 2.0);
        Top = workArea.Top + Math.Max(0, (workArea.Height - Height) / 2.0);
    }

    private void DevicesGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (_viewModel.SelectedDevice is not null)
        {
            _viewModel.OpenDeviceDetailsCommand.Execute(_viewModel.SelectedDevice);
        }
    }

    private void HistoryDevicesGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is FrameworkElement fe && fe.DataContext is DeviceItemViewModel clicked)
        {
            _viewModel.SelectedHistoryDevice = clicked;
            _viewModel.OpenDeviceDetailsCommand.Execute(clicked);
            return;
        }

        if (_viewModel.SelectedHistoryDevice is not null)
        {
            _viewModel.OpenDeviceDetailsCommand.Execute(_viewModel.SelectedHistoryDevice);
        }
    }

    private void AllDevicesGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is FrameworkElement fe && fe.DataContext is DeviceItemViewModel clicked)
        {
            _viewModel.SelectedAllDevice = clicked;
            _viewModel.OpenDeviceDetailsCommand.Execute(clicked);
            return;
        }

        if (_viewModel.SelectedAllDevice is not null)
        {
            _viewModel.OpenDeviceDetailsCommand.Execute(_viewModel.SelectedAllDevice);
        }
    }
}
