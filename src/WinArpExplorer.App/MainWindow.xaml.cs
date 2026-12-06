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
    }

    private void DevicesGrid_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (_viewModel.SelectedDevice is not null)
        {
            _viewModel.OpenDeviceDetailsCommand.Execute(_viewModel.SelectedDevice);
        }
    }
}
