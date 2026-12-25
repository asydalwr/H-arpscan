using System.Windows;
using Microsoft.Extensions.DependencyInjection;
using WinArpExplorer.App.Services;
using WinArpExplorer.App.ViewModels;
using WinArpExplorer.Core.Export;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Networking;
using WinArpExplorer.Core.Npcap;
using WinArpExplorer.Core.Oui;
using WinArpExplorer.Core.Scanning;
using WinArpExplorer.Core.Storage;

namespace WinArpExplorer.App;

public partial class App : Application
{
    private ServiceProvider? _serviceProvider;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var services = new ServiceCollection();
        services.AddSingleton<IAppLogger, FileAppLogger>();
        services.AddSingleton<IPacketCaptureProvider, NpcapPacketCaptureProvider>();
        services.AddSingleton<NpcapDiagnosticsService>();
        services.AddSingleton<OuiLookupService>();
        services.AddSingleton<NetworkAdapterService>();
        services.AddSingleton<MacChangerService>();
        services.AddSingleton<IHostnameResolver, ReverseDnsHostnameResolver>();
        services.AddSingleton<ArpScanEngine>();
        services.AddSingleton<SqliteHistoryRepository>();
        services.AddSingleton<SettingsStore>();
        services.AddSingleton<ReportExportService>();
        services.AddSingleton<IUiPlatformService, WpfUiPlatformService>();
        services.AddSingleton<MainViewModel>();
        services.AddSingleton<MainWindow>();

        _serviceProvider = services.BuildServiceProvider();

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            IAppLogger? logger = _serviceProvider.GetService<IAppLogger>();
            logger?.Error("UnhandledDomain", "Unhandled AppDomain exception", args.ExceptionObject as Exception);
        };

        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            IAppLogger? logger = _serviceProvider.GetService<IAppLogger>();
            logger?.Warn("UnobservedTask", "Unobserved background task exception", args.Exception);
            args.SetObserved();
        };

        DispatcherUnhandledException += (_, args) =>
        {
            IAppLogger? logger = _serviceProvider.GetService<IAppLogger>();
            logger?.Error("UnhandledUI", "Unhandled WPF exception", args.Exception);
            MessageBox.Show(args.Exception.Message, "H-arpscan Error", MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };

        var mainViewModel = _serviceProvider.GetRequiredService<MainViewModel>();
        mainViewModel.QueueStartupMacAction(e.Args);

        var mainWindow = _serviceProvider.GetRequiredService<MainWindow>();
        mainWindow.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _serviceProvider?.Dispose();
        base.OnExit(e);
    }
}
