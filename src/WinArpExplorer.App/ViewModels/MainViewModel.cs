using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using WinArpExplorer.App.Services;
using WinArpExplorer.Core.Export;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;
using WinArpExplorer.Core.Networking;
using WinArpExplorer.Core.Npcap;
using WinArpExplorer.Core.Oui;
using WinArpExplorer.Core.Scanning;
using WinArpExplorer.Core.Storage;

namespace WinArpExplorer.App.ViewModels;

public enum NavigationTab
{
    Scanner,
    Adapters,
    History,
    AllDevices,
    OuiExport,
    Diagnostics,
    About
}

public enum DeviceFilterMode
{
    All,
    ConflictsOnly,
    NewOnly,
    FavoritesOnly
}

public sealed class VendorFilterOption
{
    public string Key { get; init; } = string.Empty;
    public string Label { get; init; } = string.Empty;
    public int Count { get; init; }
    public bool IsAll { get; init; }
    public override string ToString() => Label;
}

public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    private readonly IAppLogger _logger;
    private readonly NpcapDiagnosticsService _diagnostics;
    private readonly NetworkAdapterService _adapterService;
    private readonly ArpScanEngine _scanEngine;
    private readonly OuiLookupService _ouiLookup;
    private readonly SqliteHistoryRepository _historyRepo;
    private readonly SettingsStore _settingsStore;
    private readonly ReportExportService _exporter;
    private readonly IUiPlatformService _ui;
    private readonly MacChangerService _macChanger;

    private AppSettings _settings;
    private CancellationTokenSource? _scanCts;
    private CancellationTokenSource? _networkDebounceCts;
    private string _lastNetworkSignature = string.Empty;
    private bool _pendingNetworkRebind;
    private (string AdapterGuid, string MacHex12, bool RestoreOriginal)? _startupMacAction;
    private ScanExecutionResult? _lastResult;
    private bool _suppressAdapterSave;
    private bool _suppressSettingsSave;
    private bool _disposed;

    public MainViewModel(
        IAppLogger logger,
        NpcapDiagnosticsService diagnostics,
        NetworkAdapterService adapterService,
        ArpScanEngine scanEngine,
        OuiLookupService ouiLookup,
        SqliteHistoryRepository historyRepo,
        SettingsStore settingsStore,
        ReportExportService exporter,
        IUiPlatformService ui,
        MacChangerService? macChanger = null)
    {
        _logger = logger;
        _diagnostics = diagnostics;
        _adapterService = adapterService;
        _scanEngine = scanEngine;
        _ouiLookup = ouiLookup;
        _historyRepo = historyRepo;
        _settingsStore = settingsStore;
        _exporter = exporter;
        _ui = ui;
        _macChanger = macChanger ?? new MacChangerService(_logger);

        _settings = _settingsStore.Load();
        _isArabic = string.Equals(_settings.Language, "ar", StringComparison.OrdinalIgnoreCase);
        _isDarkTheme = !string.Equals(_settings.Theme, "Light", StringComparison.OrdinalIgnoreCase);
        _currentFlowDirection = _isArabic ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        _timeoutMs = _settings.DefaultTimeoutMs;
        _retries = _settings.DefaultRetries;
        _packetsPerSecond = _settings.DefaultPacketsPerSecond;
        _enableReverseDns = _settings.EnableReverseDnsByDefault;
        _autoRefreshOnNetworkChange = _settings.AutoRefreshOnNetworkChange;
        _maxHistorySessions = _settings.MaxHistorySessions;

        DevicesView = CollectionViewSource.GetDefaultView(Devices);
        DevicesView.Filter = FilterDevice;
        RebuildVendorFilters();

        HistoryDevicesView = CollectionViewSource.GetDefaultView(HistoryDevices);
        HistoryDevicesView.Filter = FilterHistoryDevice;
        RebuildHistoryVendorFilters();

        AllStoredDevicesView = CollectionViewSource.GetDefaultView(AllStoredDevices);
        AllStoredDevicesView.Filter = FilterAllStoredDevice;
        RebuildAllDevicesVendorFilters();

        SyncFavoriteMacsFromSettings();

        foreach (ScanProfile p in _settings.SavedProfiles)
            SavedProfiles.Add(p);

        foreach (LogEntry entry in _logger.GetRecentEntries(150))
            LogEntries.Add(entry);

        _logger.EntryLogged += OnLogEntry;
        NetworkChange.NetworkAddressChanged += OnNetworkEnvironmentChanged;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;

        _ui.ApplyThemeAndLanguage(_isDarkTheme, _isArabic);
        RefreshOuiStats();
        _ = InitializeAsync();
    }

    public void QueueStartupMacAction(string[] args)
    {
        if (MacChangerService.TryParseStartupMacAction(args, out string guid, out string macHex12, out bool restore))
        {
            _startupMacAction = (guid, macHex12, restore);
        }
    }

    private async Task InitializeAsync()
    {
        try
        {
            Task historyTask = RefreshHistoryAsync();
            await RefreshDiagnosticsAsync();
            await RefreshAdaptersInternalAsync(isAutoTriggered: false);
            await historyTask;

            if (_startupMacAction is { } pending)
            {
                _startupMacAction = null;
                await ExecuteStartupMacActionAsync(pending.AdapterGuid, pending.MacHex12, pending.RestoreOriginal);
            }
        }
        catch (Exception ex)
        {
            _logger.Warn("UI", "Initial background load encountered an error.", ex);
        }
    }

    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = new();
    public ObservableCollection<DeviceItemViewModel> Devices { get; } = new();
    public ICollectionView DevicesView { get; }
    public ObservableCollection<VendorFilterOption> VendorFilters { get; } = new();
    public ObservableCollection<HistorySessionItemViewModel> ScanHistory { get; } = new();
    public ObservableCollection<DeviceItemViewModel> HistoryDevices { get; } = new();
    public ICollectionView HistoryDevicesView { get; }
    public ObservableCollection<VendorFilterOption> HistoryVendorFilters { get; } = new();
    public ObservableCollection<DeviceItemViewModel> AllStoredDevices { get; } = new();
    public ICollectionView AllStoredDevicesView { get; }
    public ObservableCollection<VendorFilterOption> AllDevicesVendorFilters { get; } = new();
    private bool _allDevicesDirty = true;
    public ObservableCollection<FavoriteMacEntry> FavoriteMacs { get; } = new();
    private readonly HashSet<string> _favoriteMacSet = new(StringComparer.OrdinalIgnoreCase);
    public ObservableCollection<DeviceItemViewModel> DisappearedDevices { get; } = new();
    public ObservableCollection<ScanProfile> SavedProfiles { get; } = new();
    public ObservableCollection<LogEntry> LogEntries { get; } = new();

    [ObservableProperty] private NavigationTab _activeTab = NavigationTab.Scanner;
    [ObservableProperty] private bool _isArabic;
    [ObservableProperty] private bool _isDarkTheme;
    [ObservableProperty] private FlowDirection _currentFlowDirection = FlowDirection.RightToLeft;

    // KPI Dashboard Properties
    [ObservableProperty] private int _discoveredDevicesCount;
    [ObservableProperty] private int _scannedIpsCount;
    [ObservableProperty] private int _conflictsCount;
    [ObservableProperty] private int _newDevicesCount;
    [ObservableProperty] private string _localIpDisplay = "-";
    [ObservableProperty] private string _subnetMaskDisplay = "-";
    [ObservableProperty] private string _gatewayDisplay = "-";
    [ObservableProperty] private string _selectedAdapterName = "-";
    [ObservableProperty] private string _npcapStatusSummary = "-";
    [ObservableProperty] private bool _isNpcapReady;
    [ObservableProperty] private string _privilegeStatusSummary = "-";
    [ObservableProperty] private bool _isAdministrator;
    [ObservableProperty] private string _lastScanTimeDisplay = "-";
    [ObservableProperty] private string _scanDurationDisplay = "-";

    // Adapter Selection & Scope
    [ObservableProperty] private NetworkAdapterInfo? _selectedAdapter;
    [ObservableProperty] private string _adapterWarningText = string.Empty;
    [ObservableProperty] private ScanScopeMode _selectedScopeMode = ScanScopeMode.AutoLocalSubnet;
    [ObservableProperty] private ScanMode _selectedScanMode = ScanMode.Hybrid;
    [ObservableProperty] private int _passiveListenSeconds = 0;
    [ObservableProperty] private string _manualCidr = "192.168.1.0/24";
    [ObservableProperty] private string _rangeStartIp = "192.168.1.1";
    [ObservableProperty] private string _rangeEndIp = "192.168.1.254";
    [ObservableProperty] private int _timeoutMs = 1200;
    [ObservableProperty] private int _retries = 2;
    [ObservableProperty] private int _packetsPerSecond = 250;
    [ObservableProperty] private bool _enableReverseDns = true;
    [ObservableProperty] private bool _strictConflictAudit;
    [ObservableProperty] private ScanProfile? _selectedProfile;
    [ObservableProperty] private string _newProfileName = string.Empty;

    // Scan State & Progress
    [ObservableProperty] private bool _isScanning;
    [ObservableProperty] private bool _isPaused;
    [ObservableProperty] private double _progressPercent;
    [ObservableProperty] private string _progressStatusText = string.Empty;
    [ObservableProperty] private string _liveStatsSummary = string.Empty;

    // Results Filtering & Selection
    [ObservableProperty] private string _searchText = string.Empty;
    [ObservableProperty] private DeviceFilterMode _selectedDeviceFilter = DeviceFilterMode.All;
    [ObservableProperty] private VendorFilterOption? _selectedVendorFilter;
    [ObservableProperty] private bool _groupByVendor;
    [ObservableProperty] private bool _autoRefreshOnNetworkChange = true;
    [ObservableProperty] private bool _isMacChanging;
    [ObservableProperty] private DeviceItemViewModel? _selectedDevice;

    // History & Diff
    [ObservableProperty] private HistorySessionItemViewModel? _selectedHistorySession;
    [ObservableProperty] private DeviceItemViewModel? _selectedHistoryDevice;
    [ObservableProperty] private VendorFilterOption? _selectedHistoryVendorFilter;
    [ObservableProperty] private bool _groupHistoryByVendor;
    [ObservableProperty] private bool _showHistoryFavoritesOnly;
    [ObservableProperty] private FavoriteMacEntry? _selectedFavoriteMac;
    [ObservableProperty] private int _favoriteMacsCount;
    [ObservableProperty] private bool _hasFavoriteMacs;
    [ObservableProperty] private int _selectedHistoryCount;
    [ObservableProperty] private bool _hasSelectedHistory;
    [ObservableProperty] private bool _hasHistorySessions;
    [ObservableProperty] private bool _hasSelectedHistoryRow;
    [ObservableProperty] private bool _canDeleteSelectedHistory;
    [ObservableProperty] private int _maxHistorySessions = 50;
    [ObservableProperty] private string _databaseSizeDisplay = "-";
    [ObservableProperty] private bool _isCompactingDb;
    [ObservableProperty] private bool _canCompactDb = true;
    [ObservableProperty] private string _comparisonSummaryText = string.Empty;

    // All Unique Stored Devices
    [ObservableProperty] private DeviceItemViewModel? _selectedAllDevice;
    [ObservableProperty] private string _allDevicesSearchText = string.Empty;
    [ObservableProperty] private VendorFilterOption? _selectedAllDevicesVendorFilter;
    [ObservableProperty] private bool _groupAllDevicesByVendor;
    [ObservableProperty] private bool _showAllDevicesFavoritesOnly;
    [ObservableProperty] private int _uniqueAllDevicesCount;
    [ObservableProperty] private int _uniqueMacsCount;
    [ObservableProperty] private int _uniqueIpsCount;
    [ObservableProperty] private int _uniqueVendorsCount;
    [ObservableProperty] private int _allDevicesFilteredCount;
    [ObservableProperty] private bool _isLoadingAllDevices;

    // OUI
    [ObservableProperty] private int _ouiEntryCount;
    [ObservableProperty] private string _ouiLastUpdatedDisplay = "-";
    [ObservableProperty] private string _ouiSourcePath = string.Empty;
    [ObservableProperty] private string _ouiLookupInput = string.Empty;
    [ObservableProperty] private string _ouiLookupOutput = string.Empty;
    [ObservableProperty] private bool _isOuiUpdating;

    // Diagnostics & Notifications
    [ObservableProperty] private NpcapStatusInfo _npcapStatus = new();
    [ObservableProperty] private string _notificationMessage = string.Empty;
    [ObservableProperty] private string _notificationKind = "Info"; // Info, Success, Warning, Error
    [ObservableProperty] private bool _hasNotification;

    partial void OnActiveTabChanged(NavigationTab value)
    {
        if (value == NavigationTab.AllDevices && _allDevicesDirty)
        {
            _ = RefreshAllDevicesAsync();
        }
    }

    partial void OnIsArabicChanged(bool value)
    {
        CurrentFlowDirection = value ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        _settings.Language = value ? "ar" : "en";
        if (!_suppressSettingsSave)
            SaveSettingsBackground();
        _ui.ApplyThemeAndLanguage(IsDarkTheme, value);
        UpdatePrivilegeAndNpcapLabels();
        RebuildVendorFilters();
        RebuildHistoryVendorFilters();
        RebuildAllDevicesVendorFilters();
        RefreshOuiStats();
    }

    partial void OnAutoRefreshOnNetworkChangeChanged(bool value)
    {
        _settings.AutoRefreshOnNetworkChange = value;
        if (!_suppressSettingsSave)
            SaveSettingsBackground();
    }

    partial void OnMaxHistorySessionsChanged(int value)
    {
        int clamped = Math.Clamp(value, 0, 1000);
        if (clamped != value)
        {
            MaxHistorySessions = clamped;
            return;
        }
        _settings.MaxHistorySessions = clamped;
        if (!_suppressSettingsSave)
            SaveSettingsBackground();
    }

    partial void OnIsCompactingDbChanged(bool value)
    {
        CanCompactDb = !value;
    }

    partial void OnSelectedVendorFilterChanged(VendorFilterOption? value) => DevicesView.Refresh();

    partial void OnGroupByVendorChanged(bool value)
    {
        DevicesView.GroupDescriptions.Clear();
        if (value)
        {
            DevicesView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(DeviceItemViewModel.Vendor)));
        }
        DevicesView.Refresh();
    }

    partial void OnSelectedHistoryVendorFilterChanged(VendorFilterOption? value) => HistoryDevicesView.Refresh();

    partial void OnGroupHistoryByVendorChanged(bool value)
    {
        HistoryDevicesView.GroupDescriptions.Clear();
        if (value)
        {
            HistoryDevicesView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(DeviceItemViewModel.Vendor)));
        }
        HistoryDevicesView.Refresh();
    }

    partial void OnShowHistoryFavoritesOnlyChanged(bool value) => HistoryDevicesView.Refresh();

    partial void OnAllDevicesSearchTextChanged(string value) => RefreshAllDevicesViewAndCount();

    partial void OnSelectedAllDevicesVendorFilterChanged(VendorFilterOption? value) => RefreshAllDevicesViewAndCount();

    partial void OnGroupAllDevicesByVendorChanged(bool value)
    {
        AllStoredDevicesView.GroupDescriptions.Clear();
        if (value)
        {
            AllStoredDevicesView.GroupDescriptions.Add(new PropertyGroupDescription(nameof(DeviceItemViewModel.Vendor)));
        }
        RefreshAllDevicesViewAndCount();
    }

    partial void OnShowAllDevicesFavoritesOnlyChanged(bool value) => RefreshAllDevicesViewAndCount();

    partial void OnIsDarkThemeChanged(bool value)
    {
        _settings.Theme = value ? "Dark" : "Light";
        if (!_suppressSettingsSave)
            SaveSettingsBackground();
        _ui.ApplyThemeAndLanguage(value, IsArabic);
    }

    partial void OnSelectedAdapterChanged(NetworkAdapterInfo? value)
    {
        if (value is null)
        {
            LocalIpDisplay = "-";
            SubnetMaskDisplay = "-";
            GatewayDisplay = "-";
            SelectedAdapterName = "-";
            AdapterWarningText = IsArabic ? "الرجاء اختيار بطاقة شبكة." : "Please select a network adapter.";
            return;
        }

        LocalIpDisplay = value.IPv4Display;
        SubnetMaskDisplay = value.SubnetMaskDisplay;
        GatewayDisplay = value.GatewayDisplay;
        SelectedAdapterName = value.Name;
        if (!_suppressAdapterSave && !string.Equals(_settings.LastSelectedAdapterId, value.Id, StringComparison.Ordinal))
        {
            _settings.LastSelectedAdapterId = value.Id;
            SaveSettingsBackground();
        }

        if (!value.IsSuitableForArpScan)
        {
            AdapterWarningText = IsArabic
                ? $"هذه البطاقة غير مناسبة للفحص: {value.UnsuitabilityReason}"
                : $"Adapter unsuitable for ARP scan: {value.UnsuitabilityReason}";
        }
        else if (value.UnsuitabilityReasonCode == "APIPA_WARNING")
        {
            AdapterWarningText = value.UnsuitabilityReason;
        }
        else
        {
            AdapterWarningText = string.Empty;
            if (value.IPv4Address is not null && value.SubnetMask is not null)
            {
                ManualCidr = value.CidrDisplay;
            }
        }
    }

    partial void OnSearchTextChanged(string value) => DevicesView.Refresh();
    partial void OnSelectedDeviceFilterChanged(DeviceFilterMode value) => DevicesView.Refresh();

    partial void OnSelectedProfileChanged(ScanProfile? value)
    {
        if (value is null) return;
        SelectedScopeMode = value.ScopeMode;
        SelectedScanMode = value.Mode;
        PassiveListenSeconds = value.PassiveListenSeconds;
        if (!string.IsNullOrWhiteSpace(value.ManualCidr)) ManualCidr = value.ManualCidr;
        if (!string.IsNullOrWhiteSpace(value.RangeStartIp)) RangeStartIp = value.RangeStartIp;
        if (!string.IsNullOrWhiteSpace(value.RangeEndIp)) RangeEndIp = value.RangeEndIp;
        TimeoutMs = value.TimeoutMs;
        Retries = value.Retries;
        PacketsPerSecond = value.PacketsPerSecond;
        EnableReverseDns = value.EnableReverseDns;
    }

    partial void OnSelectedHistorySessionChanged(HistorySessionItemViewModel? value)
    {
        UpdateHistorySelectionState();
        SelectedHistoryDevice = null;
        HistoryDevices.Clear();
        RebuildHistoryVendorFilters();
        if (value is null) return;
        long sessionId = value.Id;
        _ = LoadHistorySessionDevicesAsync(sessionId);
    }

    private async Task LoadHistorySessionDevicesAsync(long sessionId)
    {
        try
        {
            List<DiscoveredDevice> list = await Task.Run(() => _historyRepo.GetSessionDevices(sessionId));
            if (SelectedHistorySession?.Id != sessionId) return;
            SelectedHistoryDevice = null;
            HistoryDevices.Clear();
            foreach (DiscoveredDevice dev in list)
                HistoryDevices.Add(new DeviceItemViewModel(dev) { IsFavorite = IsMacFavorite(dev.MacAddress) });
            RebuildHistoryVendorFilters();
        }
        catch (Exception ex)
        {
            _logger.Warn("History", $"Failed loading devices for session #{sessionId}.", ex);
            ShowBanner("Error", IsArabic ? "تعذر تحميل أجهزة الجلسة من السجل." : $"Failed loading session devices: {ex.Message}");
        }
    }

    [RelayCommand]
    private void Navigate(NavigationTab tab) => ActiveTab = tab;

    [RelayCommand]
    private void ToggleLanguage() => IsArabic = !IsArabic;

    [RelayCommand]
    private void ToggleTheme() => IsDarkTheme = !IsDarkTheme;

    [RelayCommand]
    private void DismissNotification() => HasNotification = false;

    [RelayCommand]
    private async Task RefreshDiagnosticsAsync()
    {
        NpcapStatusInfo status = await Task.Run(() => _diagnostics.Inspect());
        NpcapStatus = status;
        IsNpcapReady = status.CanCapture;
        IsAdministrator = status.IsAdministrator;
        UpdatePrivilegeAndNpcapLabels();

        if (!status.IsInstalled)
        {
            ShowBanner("Warning", IsArabic
                ? "لم يتم العثور على Npcap. قم بتثبيته من https://npcap.com/#download لتفعيل إرسال واستقبال حزم ARP."
                : "Npcap is not installed. Download and install Npcap from https://npcap.com/#download to enable raw ARP scanning.");
        }
        else if (!status.CanCapture)
        {
            ShowBanner("Warning", status.DiagnosticMessage);
        }
    }

    [RelayCommand]
    private Task RefreshAdaptersAsync() => RefreshAdaptersInternalAsync(isAutoTriggered: false);

    private async Task RefreshAdaptersInternalAsync(bool isAutoTriggered)
    {
        string? prevId = SelectedAdapter?.Id ?? _settings.LastSelectedAdapterId;
        string prevSignature = _lastNetworkSignature;
        (IReadOnlyList<NetworkAdapterInfo> list, string? warn) = await Task.Run(() =>
        {
            IReadOnlyList<NetworkAdapterInfo> discovered = _adapterService.DiscoverAdapters(out string? w);
            return (discovered, w);
        });

        _suppressAdapterSave = true;
        NetworkAdapterInfo? newlySelected;
        try
        {
            Adapters.Clear();
            foreach (NetworkAdapterInfo a in list)
                Adapters.Add(a);

            // Prefer previous adapter if it is still up & suitable; otherwise bind automatically to the active suitable adapter.
            newlySelected = Adapters.FirstOrDefault(a => a.Id == prevId && a.IsSuitableForArpScan)
                            ?? Adapters.FirstOrDefault(a => a.IsSuitableForArpScan)
                            ?? Adapters.FirstOrDefault();

            SelectedAdapter = newlySelected;
        }
        finally
        {
            _suppressAdapterSave = false;
        }

        string newSignature = NetworkAdapterService.BuildNetworkSignature(newlySelected);
        bool signatureChanged = !string.IsNullOrEmpty(prevSignature) &&
                                !string.Equals(prevSignature, newSignature, StringComparison.OrdinalIgnoreCase);
        _lastNetworkSignature = newSignature;

        if (isAutoTriggered && signatureChanged)
        {
            if (newlySelected is { IsSuitableForArpScan: true })
            {
                _logger.Info("NetworkWatch", $"Network changed automatically -> rebound to '{newlySelected.Name}' ({newlySelected.IPv4Display}, {newlySelected.CidrDisplay}).");
                ShowBanner("Info", IsArabic
                    ? $"تم التبديل إلى شبكة جديدة وتحديث الربط تلقائياً: {newlySelected.Name} ({newlySelected.IPv4Display} • {newlySelected.CidrDisplay})"
                    : $"Network changed — automatically rebound to {newlySelected.Name} ({newlySelected.IPv4Display} • {newlySelected.CidrDisplay})");
            }
            else
            {
                ShowBanner("Warning", IsArabic
                    ? "تم اكتشاف تغيّر في الاتصال الشبكي. لا توجد بطاقة متصلة وجاهزة للفحص حالياً."
                    : "Network change detected. No connected adapter is currently ready for ARP scanning.");
            }
        }
        else if (!string.IsNullOrWhiteSpace(warn) && !isAutoTriggered)
        {
            ShowBanner("Warning", warn);
        }
    }

    private void OnNetworkEnvironmentChanged(object? sender, EventArgs e)
        => ScheduleAutoNetworkRebind();

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
        => ScheduleAutoNetworkRebind();

    private void ScheduleAutoNetworkRebind()
    {
        if (_disposed || !AutoRefreshOnNetworkChange)
            return;

        if (IsScanning)
        {
            _pendingNetworkRebind = true;
            return;
        }

        CancellationTokenSource cts;
        try
        {
            _networkDebounceCts?.Cancel();
            _networkDebounceCts?.Dispose();
            cts = new CancellationTokenSource();
            _networkDebounceCts = cts;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(1200, cts.Token).ConfigureAwait(false);
                if (_disposed || !AutoRefreshOnNetworkChange) return;

                Dispatcher? dispatcher = Application.Current?.Dispatcher;
                if (dispatcher is null || dispatcher.HasShutdownStarted || dispatcher.HasShutdownFinished)
                    return;

                await dispatcher.InvokeAsync(async () =>
                {
                    if (_disposed || !AutoRefreshOnNetworkChange) return;
                    if (IsScanning)
                    {
                        _pendingNetworkRebind = true;
                        return;
                    }
                    await RefreshAdaptersInternalAsync(isAutoTriggered: true);
                }).Task.Unwrap().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Debounced by a newer network change event
            }
            catch (Exception ex)
            {
                _logger.Warn("NetworkWatch", "Auto network rebind failed.", ex);
            }
        });
    }

    [RelayCommand]
    private void ApplyQuickPreset()
    {
        TimeoutMs = 700;
        Retries = 1;
        PacketsPerSecond = 500;
        EnableReverseDns = false;
        ShowBanner("Info", IsArabic ? "تم تطبيق إعدادات الفحص السريع." : "Applied Quick Scan preset.");
    }

    [RelayCommand]
    private void ApplyDetailedPreset()
    {
        TimeoutMs = 2500;
        Retries = 3;
        PacketsPerSecond = 150;
        EnableReverseDns = true;
        ShowBanner("Info", IsArabic ? "تم تطبيق إعدادات الفحص التفصيلي." : "Applied Detailed Scan preset.");
    }

    [RelayCommand]
    private void SaveCurrentProfile()
    {
        string name = string.IsNullOrWhiteSpace(NewProfileName)
            ? $"Profile {SavedProfiles.Count + 1}"
            : NewProfileName.Trim();

        var profile = new ScanProfile
        {
            Name = name,
            ScopeMode = SelectedScopeMode,
            Mode = SelectedScanMode,
            ManualCidr = ManualCidr,
            RangeStartIp = RangeStartIp,
            RangeEndIp = RangeEndIp,
            TimeoutMs = TimeoutMs,
            Retries = Retries,
            PacketsPerSecond = PacketsPerSecond,
            PassiveListenSeconds = PassiveListenSeconds,
            EnableReverseDns = EnableReverseDns
        };

        _settings.SavedProfiles.RemoveAll(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        _settings.SavedProfiles.Add(profile);
        SaveSettingsBackground();

        SavedProfiles.Clear();
        foreach (ScanProfile p in _settings.SavedProfiles)
            SavedProfiles.Add(p);

        SelectedProfile = SavedProfiles.FirstOrDefault(p => p.Name == name);
        NewProfileName = string.Empty;
        ShowBanner("Success", IsArabic ? $"تم حفظ ملف الإعدادات '{name}'." : $"Saved scan profile '{name}'.");
    }

    [RelayCommand]
    private async Task StartScanAsync()
    {
        if (IsScanning) return;
        IsScanning = true;
        IsPaused = false;
        bool startedExecution = false;

        try
        {
            await RefreshDiagnosticsAsync();
            if (!NpcapStatus.CanCapture)
            {
                ShowBanner("Error", NpcapStatus.DiagnosticMessage);
                ActiveTab = NavigationTab.Diagnostics;
                return;
            }

            if (SelectedAdapter is null)
            {
                ShowBanner("Error", IsArabic ? "اختر بطاقة شبكة أولاً." : "Please select a network adapter first.");
                return;
            }

            if (!SelectedAdapter.IsSuitableForArpScan)
            {
                ShowBanner("Error", SelectedAdapter.UnsuitabilityReason);
                return;
            }

            var initialConfig = new ScanConfiguration
            {
                Adapter = SelectedAdapter,
                ScopeMode = SelectedScopeMode,
                Mode = SelectedScanMode,
                ManualCidr = ManualCidr,
                RangeStartIp = RangeStartIp,
                RangeEndIp = RangeEndIp,
                TimeoutMs = TimeoutMs,
                Retries = Retries,
                PacketsPerSecond = PacketsPerSecond,
                PassiveListenSeconds = PassiveListenSeconds,
                EnableReverseDns = EnableReverseDns,
                ProbeDiscoveredOnRetry = StrictConflictAudit,
                AllowOutOfSubnetWithConfirmation = false
            };

            TargetCalculationResult preCheck = CidrCalculator.BuildTargetsForConfiguration(
                initialConfig,
                _settings.LargeRangeWarningThreshold,
                _settings.MaxAllowedHosts);

            bool allowOutOfSubnet = false;
            if (!preCheck.IsSuccess)
            {
                if (preCheck.ErrorCode == "OUT_OF_SUBNET_REQUIRES_CONFIRMATION" && !preCheck.IsPublicRange)
                {
                    string prompt = IsArabic
                        ? $"النطاق المحدد ({preCheck.NormalizedRangeDisplay}) يقع خارج الشبكة الفرعية المتصلة بالبطاقة ({SelectedAdapter.CidrDisplay}).\nهل أنت متأكد من أن هذا النطاق مرتبط مباشرة بالبطاقة ومصرّح لك بفحصه؟"
                        : $"Target range ({preCheck.NormalizedRangeDisplay}) is outside the adapter's connected subnet ({SelectedAdapter.CidrDisplay}).\nConfirm this range is directly reachable on this segment and authorized for scanning?";
                    if (!_ui.ConfirmAction("H-arpscan", prompt))
                        return;

                    allowOutOfSubnet = true;
                    initialConfig = new ScanConfiguration
                    {
                        Adapter = SelectedAdapter,
                        ScopeMode = SelectedScopeMode,
                        Mode = SelectedScanMode,
                        ManualCidr = ManualCidr,
                        RangeStartIp = RangeStartIp,
                        RangeEndIp = RangeEndIp,
                        TimeoutMs = TimeoutMs,
                        Retries = Retries,
                        PacketsPerSecond = PacketsPerSecond,
                        PassiveListenSeconds = PassiveListenSeconds,
                        EnableReverseDns = EnableReverseDns,
                        ProbeDiscoveredOnRetry = StrictConflictAudit,
                        AllowOutOfSubnetWithConfirmation = true
                    };
                    preCheck = CidrCalculator.BuildTargetsForConfiguration(
                        initialConfig,
                        _settings.LargeRangeWarningThreshold,
                        _settings.MaxAllowedHosts);
                }

                if (!preCheck.IsSuccess)
                {
                    ShowBanner("Error", preCheck.ErrorMessage);
                    return;
                }
            }

            if (preCheck.IsLargeRange)
            {
                string warnMsg = IsArabic
                    ? $"سيتم فحص {preCheck.Targets.Count} عنوان IPv4، وهو نطاق واسع قد يستغرق وقتاً أطول. هل تريد المتابعة؟"
                    : $"This scan targets {preCheck.Targets.Count} IPv4 addresses, which is a large range. Continue?";
                if (!_ui.ConfirmAction("H-arpscan", warnMsg))
                    return;
            }

            Devices.Clear();
            DisappearedDevices.Clear();
            ComparisonSummaryText = string.Empty;
            DiscoveredDevicesCount = 0;
            ConflictsCount = 0;
            NewDevicesCount = 0;
            ScannedIpsCount = preCheck.Targets.Count;
            ProgressPercent = 0;
            ProgressStatusText = IsArabic ? "جاري تهيئة الفحص..." : "Initializing ARP scan...";
            startedExecution = true;

            var deviceIndex = new Dictionary<uint, DeviceItemViewModel>();
            var pendingQueue = new ConcurrentQueue<DiscoveredDevice>();

            void FlushPendingDevices()
            {
                if (pendingQueue.IsEmpty) return;

                var latestByIp = new Dictionary<uint, DiscoveredDevice>();
                while (pendingQueue.TryDequeue(out DiscoveredDevice? d))
                    latestByIp[d.IpNumeric] = d;

                foreach (DiscoveredDevice dev in latestByIp.Values.OrderBy(x => x.IpNumeric))
                {
                    if (!deviceIndex.TryGetValue(dev.IpNumeric, out DeviceItemViewModel? vm))
                    {
                        vm = new DeviceItemViewModel(dev) { IsFavorite = IsMacFavorite(dev.MacAddress) };
                        deviceIndex[dev.IpNumeric] = vm;
                        InsertSortedByIp(vm);
                    }
                    else
                    {
                        vm.SyncFromModel();
                    }
                }
                DiscoveredDevicesCount = Devices.Count;
                ConflictsCount = Devices.Count(d => d.HasConflict);
                NewDevicesCount = Devices.Count(d => d.IsNewDevice || d.Status == DeviceStatus.New);
                RebuildVendorFilters();
            }

            var uiFlushTimer = new DispatcherTimer(DispatcherPriority.Background)
            {
                Interval = TimeSpan.FromMilliseconds(100)
            };
            uiFlushTimer.Tick += (_, _) => FlushPendingDevices();
            uiFlushTimer.Start();

            _scanCts = new CancellationTokenSource();

            var progressHandler = new Progress<ScanProgress>(p =>
            {
                ProgressPercent = p.PercentComplete;
                DiscoveredDevicesCount = Math.Max(Devices.Count, p.DevicesFound);
                ScanDurationDisplay = $"{p.Elapsed.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture)}s";
                ProgressStatusText = p.State == ScanRunStatus.Paused
                    ? (IsArabic ? "متوقف مؤقتاً" : "Paused")
                    : (IsArabic
                        ? $"الجولة {p.CurrentRound}/{p.TotalRounds} • {p.ProbesSent}/{p.TotalTargets * p.TotalRounds} حزمة • {p.CurrentTargetIp}"
                        : $"Round {p.CurrentRound}/{p.TotalRounds} • {p.ProbesSent}/{p.TotalTargets * p.TotalRounds} probes • {p.CurrentTargetIp}");
            });

            try
            {
                var finalConfig = new ScanConfiguration
                {
                    Adapter = SelectedAdapter,
                    ScopeMode = SelectedScopeMode,
                    Mode = SelectedScanMode,
                    ManualCidr = ManualCidr,
                    RangeStartIp = RangeStartIp,
                    RangeEndIp = RangeEndIp,
                    TimeoutMs = TimeoutMs,
                    Retries = Retries,
                    PacketsPerSecond = PacketsPerSecond,
                    PassiveListenSeconds = PassiveListenSeconds,
                    EnableReverseDns = EnableReverseDns,
                    ProbeDiscoveredOnRetry = StrictConflictAudit,
                    AllowOutOfSubnetWithConfirmation = allowOutOfSubnet
                };

                ScanExecutionResult result = await _scanEngine.ExecuteScanAsync(
                    finalConfig,
                    progress: progressHandler,
                    onDeviceDiscoveredOrUpdated: dev => pendingQueue.Enqueue(dev),
                    largeRangeThreshold: _settings.LargeRangeWarningThreshold,
                    maxAllowedHosts: _settings.MaxAllowedHosts,
                    cancellationToken: _scanCts.Token);

                uiFlushTimer.Stop();
                FlushPendingDevices();

                await Task.Run(() =>
                {
                    if (result.Summary.Status == ScanRunStatus.Completed)
                        _historyRepo.CompareWithLatestPrevious(result);
                    _historyRepo.SaveScanResult(result);
                    if (_settings.MaxHistorySessions > 0)
                        _historyRepo.PruneOldSessions(_settings.MaxHistorySessions);
                });
                _lastResult = result;

                foreach (DeviceItemViewModel vm in Devices)
                    vm.SyncFromModel();

                if (result.ComparisonWithPrevious is { PreviousSessionId: not null } cmp)
                {
                    foreach (DiscoveredDevice d in cmp.DisappearedDevices)
                        DisappearedDevices.Add(new DeviceItemViewModel(d));

                    ComparisonSummaryText = IsArabic
                        ? $"مقارنة بالفحص #{cmp.PreviousSessionId}: {cmp.NewDevices.Count} جهاز جديد • {cmp.DisappearedDevices.Count} اختفى • {cmp.ChangedMacDevices.Count} تغيّر MAC"
                        : $"Compared to scan #{cmp.PreviousSessionId}: {cmp.NewDevices.Count} new • {cmp.DisappearedDevices.Count} disappeared • {cmp.ChangedMacDevices.Count} MAC changed";
                }

                DiscoveredDevicesCount = result.Summary.DevicesFound;
                ConflictsCount = result.Summary.ConflictsFound;
                NewDevicesCount = result.Summary.NewDevicesCount;
                ScannedIpsCount = result.Summary.TotalTargetsScanned;
                LastScanTimeDisplay = result.Summary.StartedAtUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
                ScanDurationDisplay = $"{result.Summary.Duration.TotalSeconds.ToString("0.00", CultureInfo.InvariantCulture)}s";
                LiveStatsSummary = IsArabic
                    ? $"{result.Summary.TargetRange} • {result.Summary.DevicesFound}/{result.Summary.TotalTargetsScanned} • {result.Summary.ConflictsFound} تعارض"
                    : $"{result.Summary.TargetRange} • {result.Summary.DevicesFound}/{result.Summary.TotalTargetsScanned} • {result.Summary.ConflictsFound} conflicts";

                await RefreshHistoryAsync();

                if (result.Summary.Status == ScanRunStatus.Cancelled)
                {
                    ProgressStatusText = IsArabic ? "تم إلغاء الفحص" : "Scan Cancelled";
                    ShowBanner("Warning", IsArabic ? "تم إلغاء الفحص بنجاح وحفظ النتائج الجزئية." : "Scan cancelled cleanly.");
                }
                else
                {
                    ProgressPercent = 100;
                    ProgressStatusText = IsArabic ? "اكتمل الفحص" : "Scan Completed";
                    ShowBanner("Success", IsArabic
                        ? $"اكتمل الفحص: تم العثور على {result.Summary.DevicesFound} جهاز ({result.Summary.ConflictsFound} تعارض)."
                        : $"Scan complete: {result.Summary.DevicesFound} devices found ({result.Summary.ConflictsFound} conflicts).");
                }
            }
            catch (Exception ex)
            {
                uiFlushTimer.Stop();
                FlushPendingDevices();
                ProgressStatusText = IsArabic ? "فشل الفحص" : "Scan Failed";
                ShowBanner("Error", ex.Message);
            }
            finally
            {
                uiFlushTimer.Stop();
                _scanCts?.Dispose();
                _scanCts = null;
            }
        }
        finally
        {
            if (startedExecution || IsScanning)
            {
                IsScanning = false;
                IsPaused = false;
            }
            if (_pendingNetworkRebind && AutoRefreshOnNetworkChange && !_disposed)
            {
                _pendingNetworkRebind = false;
                ScheduleAutoNetworkRebind();
            }
        }
    }

    [RelayCommand]
    private void PauseResumeScan()
    {
        if (!IsScanning) return;
        if (_scanEngine.IsPaused)
        {
            _scanEngine.Resume();
            IsPaused = false;
        }
        else
        {
            _scanEngine.Pause();
            IsPaused = true;
        }
    }

    [RelayCommand]
    private void CancelScan()
    {
        if (!IsScanning) return;
        IsPaused = false;
        _scanEngine.Resume();
        _scanCts?.Cancel();
        ProgressStatusText = IsArabic ? "جاري الإلغاء..." : "Cancelling...";
    }

    [RelayCommand]
    private void CopyIp(DeviceItemViewModel? item)
    {
        DeviceItemViewModel? target = item ?? SelectedDevice;
        if (target is null) return;
        _ui.CopyToClipboard(target.IpAddress);
        ShowBanner("Info", IsArabic ? $"تم نسخ {target.IpAddress}" : $"Copied {target.IpAddress}");
    }

    [RelayCommand]
    private void CopyMac(DeviceItemViewModel? item)
    {
        DeviceItemViewModel? target = item ?? SelectedDevice;
        if (target is null) return;
        _ui.CopyToClipboard(target.MacDisplay);
        ShowBanner("Info", IsArabic ? $"تم نسخ {Ltr(target.MacDisplay)}" : $"Copied {target.MacDisplay}");
    }

    [RelayCommand]
    private void CopyRow(DeviceItemViewModel? item)
    {
        DeviceItemViewModel? target = item ?? SelectedDevice;
        if (target is null) return;
        _ui.CopyToClipboard(ReportExportService.FormatDeviceRow(target.Model));
        ShowBanner("Info", IsArabic ? "تم نسخ بيانات الصف." : "Copied row to clipboard.");
    }

    [RelayCommand]
    private void CopyAllResults()
    {
        List<DiscoveredDevice> selected = Devices.Where(d => d.IsSelected).Select(d => d.Model).ToList();
        IEnumerable<DiscoveredDevice> toCopy = selected.Count > 0
            ? selected
            : DevicesView.Cast<DeviceItemViewModel>().Select(d => d.Model);
        string text = ReportExportService.FormatDevicesForClipboard(toCopy);
        _ui.CopyToClipboard(text);
        ShowBanner("Success", IsArabic ? "تم نسخ النتائج إلى الحافظة." : "Copied results to clipboard.");
    }

    [RelayCommand]
    private void ClearFilters()
    {
        SearchText = string.Empty;
        SelectedDeviceFilter = DeviceFilterMode.All;
        SelectedVendorFilter = VendorFilters.FirstOrDefault(v => v.IsAll);
        GroupByVendor = false;
    }

    [RelayCommand]
    private void ClearHistoryFilters()
    {
        SelectedHistoryVendorFilter = HistoryVendorFilters.FirstOrDefault(v => v.IsAll);
        GroupHistoryByVendor = false;
        ShowHistoryFavoritesOnly = false;
    }

    [RelayCommand]
    private void ToggleFavoriteMac(DeviceItemViewModel? item)
    {
        DeviceItemViewModel? target = item ?? SelectedDevice;
        if (target is null) return;

        if (!MacChangerService.TryNormalizeTargetMac(target.Model.MacAddress, out _, out _, out string formattedMac, out string? err))
        {
            ShowBanner("Warning", IsArabic ? $"لا يمكن حفظ عنوان MAC غير صالح: {err}" : $"Cannot favorite invalid MAC: {err}");
            return;
        }

        int existingIdx = _settings.FavoriteMacs.FindIndex(f =>
            string.Equals(f.MacAddress, formattedMac, StringComparison.OrdinalIgnoreCase));

        if (existingIdx >= 0)
        {
            _settings.FavoriteMacs.RemoveAt(existingIdx);
            SaveSettingsBackground();
            SyncFavoriteMacsFromSettings();
            DevicesView.Refresh();
            HistoryDevicesView.Refresh();
            RefreshAllDevicesViewAndCount();
            ShowBanner("Info", IsArabic
                ? $"تمت إزالة {Ltr(formattedMac)} من المفضلة."
                : $"Removed {formattedMac} from favorites.");
            return;
        }

        if (_settings.FavoriteMacs.Count >= SettingsStore.MaxFavoriteMacs)
        {
            ShowBanner("Warning", IsArabic
                ? $"تم الوصول للحد الأقصى للمفضلة ({SettingsStore.MaxFavoriteMacs})."
                : $"Reached maximum saved favorites ({SettingsStore.MaxFavoriteMacs}).");
            return;
        }

        string label = !string.IsNullOrWhiteSpace(target.Hostname) && target.Hostname != "-"
            ? target.Hostname.Trim()
            : target.IpAddress;

        _settings.FavoriteMacs.Insert(0, new FavoriteMacEntry
        {
            MacAddress = formattedMac,
            Label = label,
            Vendor = NormalizeVendorName(target.Vendor),
            SavedAtUtc = DateTimeOffset.UtcNow
        });

        SaveSettingsBackground();
        SyncFavoriteMacsFromSettings();
        SelectedFavoriteMac = FavoriteMacs.FirstOrDefault(f =>
            string.Equals(f.MacAddress, formattedMac, StringComparison.OrdinalIgnoreCase));
        DevicesView.Refresh();
        HistoryDevicesView.Refresh();
        RefreshAllDevicesViewAndCount();
        ShowBanner("Success", IsArabic
            ? $"تم حفظ {Ltr(formattedMac)} في المفضلة."
            : $"Saved {formattedMac} to favorites.");
    }

    [RelayCommand]
    private void CopyFavoriteMac(FavoriteMacEntry? entry)
    {
        FavoriteMacEntry? target = entry ?? SelectedFavoriteMac;
        if (target is null) return;
        _ui.CopyToClipboard(target.MacAddress);
        ShowBanner("Info", IsArabic ? $"تم نسخ {Ltr(target.MacAddress)}" : $"Copied {target.MacAddress}");
    }

    [RelayCommand]
    private Task ApplyFavoriteMacAsync(FavoriteMacEntry? entry)
    {
        FavoriteMacEntry? target = entry ?? SelectedFavoriteMac;
        if (target is null) return Task.CompletedTask;
        return ApplyWifiMacWithPromptAsync(target.MacAddress);
    }

    [RelayCommand]
    private void RemoveFavoriteMac(FavoriteMacEntry? entry)
    {
        FavoriteMacEntry? target = entry ?? SelectedFavoriteMac;
        if (target is null) return;

        int removed = _settings.FavoriteMacs.RemoveAll(f =>
            string.Equals(f.MacAddress, target.MacAddress, StringComparison.OrdinalIgnoreCase));
        if (removed <= 0) return;

        SaveSettingsBackground();
        SyncFavoriteMacsFromSettings();
        DevicesView.Refresh();
        HistoryDevicesView.Refresh();
        RefreshAllDevicesViewAndCount();
        ShowBanner("Info", IsArabic
            ? $"تمت إزالة {Ltr(target.MacAddress)} من المفضلة."
            : $"Removed {target.MacAddress} from favorites.");
    }

    private void SyncFavoriteMacsFromSettings()
    {
        string? prevMac = SelectedFavoriteMac?.MacAddress;
        _favoriteMacSet.Clear();
        FavoriteMacs.Clear();
        foreach (FavoriteMacEntry fav in _settings.FavoriteMacs)
        {
            if (MacChangerService.TryNormalizeTargetMac(fav.MacAddress, out _, out _, out string formatted, out _) &&
                _favoriteMacSet.Add(formatted))
            {
                fav.MacAddress = formatted;
                FavoriteMacs.Add(fav);
            }
        }

        FavoriteMacsCount = FavoriteMacs.Count;
        HasFavoriteMacs = FavoriteMacs.Count > 0;
        SelectedFavoriteMac = prevMac is not null
            ? FavoriteMacs.FirstOrDefault(f => string.Equals(f.MacAddress, prevMac, StringComparison.OrdinalIgnoreCase))
              ?? FavoriteMacs.FirstOrDefault()
            : FavoriteMacs.FirstOrDefault();

        SyncDeviceFavoriteFlags();
    }

    private void SyncDeviceFavoriteFlags()
    {
        foreach (DeviceItemViewModel vm in Devices)
            vm.IsFavorite = IsMacFavorite(vm.Model.MacAddress);
        foreach (DeviceItemViewModel vm in HistoryDevices)
            vm.IsFavorite = IsMacFavorite(vm.Model.MacAddress);
        foreach (DeviceItemViewModel vm in AllStoredDevices)
            vm.IsFavorite = IsMacFavorite(vm.Model.MacAddress);
    }

    private bool IsMacFavorite(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac))
            return false;
        return MacChangerService.TryNormalizeTargetMac(mac, out _, out _, out string formatted, out _) &&
               _favoriteMacSet.Contains(formatted);
    }

    [RelayCommand]
    private void OpenDeviceDetails(DeviceItemViewModel? item)
    {
        DeviceItemViewModel? target = item ?? SelectedDevice;
        if (target is null) return;

        NetworkAdapterInfo? wifi = MacChangerService.SelectTargetWiFiAdapter(Adapters, SelectedAdapter);
        string backupMac = string.Empty;
        bool hasBackup = wifi is not null &&
                         _settings.OriginalMacBackups.TryGetValue(wifi.Id, out backupMac!) &&
                         !string.IsNullOrWhiteSpace(backupMac);

        var options = new DeviceDetailsOptions
        {
            Device = target,
            IsArabic = IsArabic,
            TargetAdapterName = wifi?.Name ?? string.Empty,
            CurrentAdapterMac = wifi?.MacAddress ?? "-",
            HasOriginalBackup = hasBackup,
            OriginalBackupMac = backupMac ?? string.Empty,
            IsAdministrator = NpcapDiagnosticsService.IsCurrentProcessAdministrator(),
            CanChangeMac = wifi is not null && OperatingSystem.IsWindows() && !IsScanning && !IsMacChanging,
            OnRequestApplyMac = mac => _ = ApplyWifiMacWithPromptAsync(mac),
            OnRequestRestoreOriginalMac = () => _ = RestoreOriginalWifiMacAsync()
        };

        _ui.ShowDeviceDetails(options);
    }

    [RelayCommand]
    private Task CloneSelectedDeviceMacAsync(DeviceItemViewModel? item)
    {
        DeviceItemViewModel? target = item ?? SelectedDevice;
        if (target is null) return Task.CompletedTask;
        return ApplyWifiMacWithPromptAsync(target.Model.MacAddress);
    }

    [RelayCommand]
    private async Task RestoreOriginalWifiMacAsync()
    {
        if (IsScanning)
        {
            ShowBanner("Warning", IsArabic ? "أوقف الفحص قبل استعادة عنوان MAC." : "Stop the active scan before restoring MAC address.");
            return;
        }

        NetworkAdapterInfo? wifi = MacChangerService.SelectTargetWiFiAdapter(Adapters, SelectedAdapter);
        if (wifi is null)
        {
            ShowBanner("Error", IsArabic ? "لم يتم العثور على بطاقة شبكة Wi-Fi مناسبة." : "No suitable Wi-Fi adapter found.");
            return;
        }

        _settings.OriginalMacBackups.TryGetValue(wifi.Id, out string? origMac);
        string prompt = IsArabic
            ? $"سيتم استعادة عنوان MAC الأصلي ({origMac ?? "Hardware Default"}) لبطاقة '{wifi.Name}'.\nقد ينقطع الاتصال لثوانٍ أثناء إعادة تشغيل الكرت. هل تريد المتابعة؟"
            : $"Restore the original hardware MAC ({origMac ?? "Hardware Default"}) on '{wifi.Name}'?\nConnectivity will pause briefly while the adapter restarts.";

        if (!_ui.ConfirmAction("H-arpscan — Restore MAC", prompt))
            return;

        if (OperatingSystem.IsWindows() && !NpcapDiagnosticsService.IsCurrentProcessAdministrator())
        {
            string uacMsg = IsArabic
                ? $"لاستعادة عنوان MAC لبطاقة '{wifi.Name}' تلقائياً يجب إعادة تشغيل H-arpscan كمسؤول (UAC).\nهل تسمح بذلك؟"
                : $"Administrator permission (UAC) is required to restore '{wifi.Name}' MAC address.\nRestart H-arpscan as Administrator and apply automatically?";
            if (!_ui.ConfirmAction("H-arpscan — UAC", uacMsg))
                return;

            if (MacChangerService.TryBuildSafeRestoreMacArgs(wifi.Id, out string args) && _ui.RestartAsAdministrator(args))
            {
                Application.Current?.Shutdown();
            }
            else
            {
                ShowBanner("Warning", IsArabic ? "تم إلغاء طلب التشغيل كمسؤول." : "Administrator elevation was cancelled or failed.");
            }
            return;
        }

        await ExecuteRestoreMacCoreAsync(wifi, origMac);
    }

    private async Task ApplyWifiMacWithPromptAsync(string rawTargetMac)
    {
        if (IsScanning)
        {
            ShowBanner("Warning", IsArabic ? "أوقف الفحص قبل تغيير عنوان MAC." : "Stop the active scan before changing MAC address.");
            return;
        }

        if (!MacChangerService.TryNormalizeTargetMac(rawTargetMac, out _, out _, out string formattedMac, out string? valErr))
        {
            ShowBanner("Error", valErr ?? (IsArabic ? "عنوان MAC غير صالح." : "Invalid MAC address."));
            return;
        }

        NetworkAdapterInfo? wifi = MacChangerService.SelectTargetWiFiAdapter(Adapters, SelectedAdapter);
        if (wifi is null)
        {
            ShowBanner("Error", IsArabic ? "لم يتم العثور على بطاقة شبكة Wi-Fi مناسبة." : "No suitable Wi-Fi adapter found.");
            return;
        }

        string warningMsg = IsArabic
            ? $"هل تريد تغيير عنوان MAC لبطاقة '{wifi.Name}'\nمن: {Ltr(wifi.MacAddress)}\nإلى: {Ltr(formattedMac)}\n\nتنبيه:\n• سينقطع اتصال Wi-Fi لبضع ثوانٍ أثناء إعادة تشغيل الكرت.\n• استخدام MAC جهاز نشط على نفس الشبكة قد يسبب تعارضاً في الاتصال.\n• سيتم حفظ نسخة احتياطية من العنوان الأصلي تلقائياً."
            : $"Change MAC address for adapter '{wifi.Name}'\nFrom: {wifi.MacAddress}\nTo:   {formattedMac}\n\nWarning:\n• Wi-Fi will disconnect briefly while the adapter restarts.\n• Cloning an active host's MAC on the same LAN may cause L2 conflicts.\n• Your original hardware MAC will be backed up automatically.";

        if (!_ui.ConfirmAction("H-arpscan — Wi-Fi MAC Changer", warningMsg))
            return;

        // Persist original MAC backup synchronously BEFORE any UAC relaunch.
        EnsureOriginalMacBackupSaved(wifi);

        if (OperatingSystem.IsWindows() && !NpcapDiagnosticsService.IsCurrentProcessAdministrator())
        {
            string uacPrompt = IsArabic
                ? $"يتطلب تغيير عنوان MAC صلاحيات المسؤول (Administrator / UAC).\nهل تسمح بإعادة تشغيل H-arpscan كمسؤول وتطبيق العنوان {formattedMac} تلقائياً؟"
                : $"Changing a network adapter MAC address requires Administrator privileges (UAC).\nAllow H-arpscan to restart as Administrator and automatically apply {formattedMac}?";

            if (!_ui.ConfirmAction("H-arpscan — UAC", uacPrompt))
                return;

            if (MacChangerService.TryBuildSafeApplyMacArgs(wifi.Id, formattedMac, out string args) &&
                _ui.RestartAsAdministrator(args))
            {
                Application.Current?.Shutdown();
            }
            else
            {
                ShowBanner("Warning", IsArabic ? "تم إلغاء طلب التشغيل كمسؤول." : "Administrator elevation was cancelled or failed.");
            }
            return;
        }

        await ExecuteApplyMacCoreAsync(wifi, formattedMac);
    }

    private async Task ExecuteStartupMacActionAsync(string adapterGuid, string macHex12, bool restoreOriginal)
    {
        if (!Guid.TryParse(adapterGuid, out Guid parsedGuid))
            return;

        NetworkAdapterInfo? target = Adapters.FirstOrDefault(a => Guid.TryParse(a.Id, out Guid g) && g == parsedGuid);
        if (target is null)
        {
            ShowBanner("Error", IsArabic ? "تعذر العثور على البطاقة المطلوبة بعد إعادة التشغيل كمسؤول." : "Target adapter not found after elevation.");
            return;
        }

        if (restoreOriginal)
        {
            _settings.OriginalMacBackups.TryGetValue(target.Id, out string? orig);
            await ExecuteRestoreMacCoreAsync(target, orig);
        }
        else if (MacChangerService.TryNormalizeTargetMac(macHex12, out _, out _, out string formatted, out _))
        {
            EnsureOriginalMacBackupSaved(target);
            await ExecuteApplyMacCoreAsync(target, formatted);
        }
    }

    private async Task ExecuteApplyMacCoreAsync(NetworkAdapterInfo wifi, string formattedMac)
    {
        IsMacChanging = true;
        ShowBanner("Info", IsArabic ? $"جاري تغيير MAC لبطاقة '{wifi.Name}' إلى {formattedMac}..." : $"Changing MAC on '{wifi.Name}' to {formattedMac}...");
        try
        {
            MacChangeResult res = await Task.Run(() => _macChanger.ApplyMacAddress(wifi, formattedMac));
            await RefreshAdaptersInternalAsync(isAutoTriggered: false);

            if (res.Status == MacChangeStatus.AppliedExact)
            {
                string ok = IsArabic
                    ? $"تم تغيير عنوان MAC لبطاقة '{wifi.Name}' بنجاح إلى {Ltr(res.ActualMac)}."
                    : $"Successfully changed '{wifi.Name}' MAC address to {res.ActualMac}.";
                ShowBanner("Success", ok);
                _ui.ShowInfo("H-arpscan — MAC Changer", ok);
            }
            else if (res.Status == MacChangeStatus.RejectedByDriver && !string.IsNullOrWhiteSpace(res.SuggestedLaaMac))
            {
                string laaPrompt = IsArabic
                    ? $"رفض تعريف الواي فاي العنوان الدقيق ({Ltr(formattedMac)}) وأبقى على ({Ltr(res.ActualMac)}).\nتقبل معظم تعريفات Windows العناوين المحلية (LAA: 02/06/0A/0E).\n\nهل تريد تجربة النسخة المتوافقة: {Ltr(res.SuggestedLaaMac)}؟"
                    : $"The Wi-Fi driver did not apply exact MAC ({formattedMac}); current MAC is ({res.ActualMac}).\nMost modern Windows Wi-Fi drivers require a Locally Administered Unicast MAC (second hex digit 2, 6, A, or E).\n\nApply compatible address {res.SuggestedLaaMac} instead?";

                if (_ui.ConfirmAction("H-arpscan — LAA Fallback", laaPrompt))
                {
                    MacChangeResult retryRes = await Task.Run(() => _macChanger.ApplyMacAddress(wifi, res.SuggestedLaaMac));
                    await RefreshAdaptersInternalAsync(isAutoTriggered: false);
                    if (retryRes.IsSuccess)
                    {
                        string ok = IsArabic
                            ? $"تم تطبيق عنوان LAA المتوافق بنجاح: {Ltr(retryRes.ActualMac)}"
                            : $"Applied LAA-compatible MAC address: {retryRes.ActualMac}";
                        ShowBanner("Success", ok);
                        _ui.ShowInfo("H-arpscan — MAC Changer", ok);
                    }
                    else
                    {
                        ShowBanner("Warning", retryRes.Message);
                    }
                }
                else
                {
                    ShowBanner("Warning", res.Message);
                }
            }
            else
            {
                ShowBanner("Error", res.Message);
            }
        }
        catch (Exception ex)
        {
            _logger.Error("MacChanger", "Unexpected error applying MAC.", ex);
            ShowBanner("Error", ex.Message);
        }
        finally
        {
            IsMacChanging = false;
        }
    }

    private async Task ExecuteRestoreMacCoreAsync(NetworkAdapterInfo wifi, string? originalMac)
    {
        IsMacChanging = true;
        ShowBanner("Info", IsArabic ? $"جاري استعادة MAC الأصلي لبطاقة '{wifi.Name}'..." : $"Restoring original MAC on '{wifi.Name}'...");
        try
        {
            MacChangeResult res = await Task.Run(() => _macChanger.RestoreOriginalMac(wifi, originalMac));
            await RefreshAdaptersInternalAsync(isAutoTriggered: false);
            if (res.IsSuccess)
            {
                string ok = IsArabic
                    ? $"تمت استعادة عنوان MAC الأصلي بنجاح: {Ltr(res.ActualMac)}"
                    : $"Restored original MAC address: {res.ActualMac}";
                ShowBanner("Success", ok);
                _ui.ShowInfo("H-arpscan — MAC Changer", ok);
            }
            else
            {
                ShowBanner("Error", res.Message);
            }
        }
        finally
        {
            IsMacChanging = false;
        }
    }

    private static string Ltr(string value) => $"\u200E{value}\u200E";

    private void EnsureOriginalMacBackupSaved(NetworkAdapterInfo adapter)
    {
        if (_settings.OriginalMacBackups.ContainsKey(adapter.Id))
            return;

        if (!MacChangerService.TryNormalizeTargetMac(adapter.MacAddress, out _, out _, out string formattedOrig, out _))
            return;

        _settings.OriginalMacBackups[adapter.Id] = formattedOrig;
        try
        {
            _settingsStore.Save(_settings);
        }
        catch (Exception ex)
        {
            _logger.Warn("MacChanger", "Failed saving original MAC backup before change.", ex);
        }
    }

    [RelayCommand]
    private async Task ExportCsvAsync()
    {
        ScanExecutionResult? result = GetExportableResult();
        if (result is null)
        {
            ShowBanner("Warning", IsArabic ? "لا توجد نتائج فحص لتصديرها." : "No scan results available to export.");
            return;
        }

        string? path = _ui.ShowSaveFileDialog("Export CSV", "CSV Files (*.csv)|*.csv", $"h-arpscan-{DateTime.Now:yyyyMMdd-HHmmss}.csv");
        if (string.IsNullOrWhiteSpace(path)) return;

        try
        {
            await _exporter.ExportToCsvAsync(result, path);
            ShowBanner("Success", IsArabic ? $"تم التصدير إلى {path}" : $"Exported CSV to {path}");
        }
        catch (Exception ex)
        {
            _logger.Warn("Export", "CSV export failed.", ex);
            ShowBanner("Error", IsArabic ? $"فشل تصدير CSV: {ex.Message}" : $"CSV export failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task ExportJsonAsync()
    {
        ScanExecutionResult? result = GetExportableResult();
        if (result is null)
        {
            ShowBanner("Warning", IsArabic ? "لا توجد نتائج فحص لتصديرها." : "No scan results available to export.");
            return;
        }

        string? path = _ui.ShowSaveFileDialog("Export JSON", "JSON Files (*.json)|*.json", $"h-arpscan-{DateTime.Now:yyyyMMdd-HHmmss}.json");
        if (string.IsNullOrWhiteSpace(path)) return;

        try
        {
            await _exporter.ExportToJsonAsync(result, path);
            ShowBanner("Success", IsArabic ? $"تم التصدير إلى {path}" : $"Exported JSON to {path}");
        }
        catch (Exception ex)
        {
            _logger.Warn("Export", "JSON export failed.", ex);
            ShowBanner("Error", IsArabic ? $"فشل تصدير JSON: {ex.Message}" : $"JSON export failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task ExportHtmlAsync()
    {
        ScanExecutionResult? result = GetExportableResult();
        if (result is null)
        {
            ShowBanner("Warning", IsArabic ? "لا توجد نتائج فحص لتصديرها." : "No scan results available to export.");
            return;
        }

        string? path = _ui.ShowSaveFileDialog("Export HTML Report", "HTML Files (*.html)|*.html", $"h-arpscan-report-{DateTime.Now:yyyyMMdd-HHmmss}.html");
        if (string.IsNullOrWhiteSpace(path)) return;

        try
        {
            await _exporter.ExportToHtmlAsync(result, path, IsArabic);
            ShowBanner("Success", IsArabic ? $"تم إنشاء التقرير: {path}" : $"Exported HTML report to {path}");
        }
        catch (Exception ex)
        {
            _logger.Warn("Export", "HTML export failed.", ex);
            ShowBanner("Error", IsArabic ? $"فشل تصدير تقرير HTML: {ex.Message}" : $"HTML export failed: {ex.Message}");
        }
    }

    private bool _suppressHistorySelectionNotify;

    private void OnHistoryItemPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!_suppressHistorySelectionNotify && e.PropertyName == nameof(HistorySessionItemViewModel.IsSelected))
        {
            UpdateHistorySelectionState();
        }
    }

    private void DetachScanHistoryHandlers()
    {
        foreach (HistorySessionItemViewModel item in ScanHistory)
            item.PropertyChanged -= OnHistoryItemPropertyChanged;
    }

    private void UpdateHistorySelectionState()
    {
        int count = ScanHistory.Count(h => h.IsSelected);
        SelectedHistoryCount = count;
        HasSelectedHistory = count > 0;
        HasHistorySessions = ScanHistory.Count > 0;
        HasSelectedHistoryRow = SelectedHistorySession is not null;
        CanDeleteSelectedHistory = count > 0 || SelectedHistorySession is not null;
    }

    [RelayCommand]
    private void ToggleHistoryItemSelection(HistorySessionItemViewModel? item)
    {
        HistorySessionItemViewModel? target = item ?? SelectedHistorySession;
        if (target is null) return;
        target.IsSelected = !target.IsSelected;
    }

    [RelayCommand]
    private void SelectAllHistory()
    {
        if (ScanHistory.Count == 0) return;
        _suppressHistorySelectionNotify = true;
        try
        {
            foreach (HistorySessionItemViewModel item in ScanHistory)
                item.IsSelected = true;
        }
        finally
        {
            _suppressHistorySelectionNotify = false;
        }
        UpdateHistorySelectionState();
    }

    [RelayCommand]
    private void ClearHistorySelection()
    {
        _suppressHistorySelectionNotify = true;
        try
        {
            foreach (HistorySessionItemViewModel item in ScanHistory)
                item.IsSelected = false;
        }
        finally
        {
            _suppressHistorySelectionNotify = false;
        }
        UpdateHistorySelectionState();
    }

    [RelayCommand]
    private async Task RefreshHistoryAsync()
    {
        try
        {
            int fetchLimit = MaxHistorySessions == 0 ? 100 : Math.Clamp(MaxHistorySessions, 50, 200);
            List<ScanSessionSummary> sessions = await Task.Run(() => _historyRepo.GetRecentSessions(fetchLimit));
            var prevCheckedIds = ScanHistory.Where(h => h.IsSelected).Select(h => h.Id).ToHashSet();
            long? prevActiveId = SelectedHistorySession?.Id;

            DetachScanHistoryHandlers();
            ScanHistory.Clear();
            foreach (ScanSessionSummary s in sessions)
            {
                var vm = new HistorySessionItemViewModel(s)
                {
                    IsSelected = prevCheckedIds.Contains(s.Id)
                };
                vm.PropertyChanged += OnHistoryItemPropertyChanged;
                ScanHistory.Add(vm);
            }

            if (prevActiveId.HasValue)
            {
                HistorySessionItemViewModel? restored = ScanHistory.FirstOrDefault(h => h.Id == prevActiveId.Value);
                if (restored is null)
                    HistoryDevices.Clear();
                SelectedHistorySession = restored;
            }
            UpdateHistorySelectionState();
            RefreshDatabaseSizeDisplay();
            _allDevicesDirty = true;
            if (ActiveTab == NavigationTab.AllDevices)
                await RefreshAllDevicesAsync();
        }
        catch (Exception ex)
        {
            _logger.Warn("History", "Failed loading scan history.", ex);
            ShowBanner("Error", IsArabic ? $"تعذر قراءة السجل: {ex.Message}" : $"Failed loading history: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task DeleteHistorySessionAsync(HistorySessionItemViewModel? session)
    {
        List<long> checkedIds = ScanHistory.Where(h => h.IsSelected).Select(h => h.Id).ToList();

        if (checkedIds.Count > 1)
        {
            string multiPrompt = IsArabic
                ? $"هل تريد حذف {checkedIds.Count} جلسات فحص محددة من السجل نهائياً؟"
                : $"Permanently delete {checkedIds.Count} selected scan sessions from history?";
            if (!_ui.ConfirmAction("H-arpscan", multiPrompt))
                return;

            try
            {
                int deleted = await Task.Run(() => _historyRepo.DeleteSessions(checkedIds));
                var deletedSet = checkedIds.ToHashSet();
                if (_lastResult is not null && deletedSet.Contains(_lastResult.Summary.Id))
                    _lastResult = null;
                if (SelectedHistorySession is not null && deletedSet.Contains(SelectedHistorySession.Id))
                {
                    SelectedHistorySession = null;
                    HistoryDevices.Clear();
                }

                await RefreshHistoryAsync();
                ShowBanner("Info", IsArabic ? $"تم حذف {deleted} جلسات فحص من السجل." : $"Deleted {deleted} scan sessions from history.");
            }
            catch (Exception ex)
            {
                _logger.Warn("History", "Failed deleting selected scan sessions.", ex);
                ShowBanner("Error", IsArabic ? $"فشل حذف الجلسات المحددة: {ex.Message}" : $"Failed deleting selected sessions: {ex.Message}");
            }
            return;
        }

        HistorySessionItemViewModel? target = checkedIds.Count == 1
            ? ScanHistory.FirstOrDefault(h => h.Id == checkedIds[0])
            : (session ?? SelectedHistorySession);
        if (target is null)
        {
            ShowBanner("Info", IsArabic ? "حدّد سجلاً واحداً أو أكثر للحذف." : "Select one or more records to delete.");
            return;
        }

        string prompt = IsArabic
            ? $"هل تريد حذف جلسة الفحص #{target.Id} ({target.TargetRange}) من السجل نهائياً؟"
            : $"Permanently delete scan session #{target.Id} ({target.TargetRange}) from history?";
        if (!_ui.ConfirmAction("H-arpscan", prompt))
            return;

        long id = target.Id;
        try
        {
            await Task.Run(() => _historyRepo.DeleteSession(id));
            if (_lastResult?.Summary.Id == id)
                _lastResult = null;
            if (SelectedHistorySession?.Id == id)
            {
                SelectedHistorySession = null;
                HistoryDevices.Clear();
            }
            await RefreshHistoryAsync();
            ShowBanner("Info", IsArabic ? $"تم حذف الجلسة #{id}." : $"Deleted scan session #{id}.");
        }
        catch (Exception ex)
        {
            _logger.Warn("History", $"Failed deleting session #{id}.", ex);
            ShowBanner("Error", IsArabic ? $"فشل حذف الجلسة: {ex.Message}" : $"Failed deleting session: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task DeleteAllHistoryAsync()
    {
        if (ScanHistory.Count == 0)
        {
            ShowBanner("Info", IsArabic ? "لا توجد سجلات لحذفها." : "There are no history records to delete.");
            return;
        }

        string prompt = IsArabic
            ? $"هل تريد حذف جميع السجلات ({ScanHistory.Count}) وبيانات الأجهزة المرتبطة بها نهائياً؟"
            : $"Permanently delete all {ScanHistory.Count} scan history records and their saved devices?";
        if (!_ui.ConfirmAction("H-arpscan", prompt))
            return;

        try
        {
            int deleted = await Task.Run(() => _historyRepo.DeleteAllSessions());
            if (_lastResult is not null && _lastResult.Summary.Id > 0)
                _lastResult = null;

            DetachScanHistoryHandlers();
            ScanHistory.Clear();
            SelectedHistorySession = null;
            HistoryDevices.Clear();
            UpdateHistorySelectionState();
            ClearAllStoredDevicesState();
            RefreshDatabaseSizeDisplay();
            ShowBanner("Success", IsArabic
                ? $"تم حذف جميع السجلات ({deleted}) وضغط قاعدة البيانات ({DatabaseSizeDisplay})."
                : $"Deleted all {deleted} history records and compacted database ({DatabaseSizeDisplay}).");
        }
        catch (Exception ex)
        {
            _logger.Warn("History", "Failed clearing all scan history.", ex);
            ShowBanner("Error", IsArabic ? $"فشل حذف جميع السجلات: {ex.Message}" : $"Failed deleting all records: {ex.Message}");
        }
    }

    private void ClearAllStoredDevicesState()
    {
        AllStoredDevices.Clear();
        SelectedAllDevice = null;
        UniqueAllDevicesCount = 0;
        UniqueMacsCount = 0;
        UniqueIpsCount = 0;
        UniqueVendorsCount = 0;
        AllDevicesFilteredCount = 0;
        _allDevicesDirty = false;
        RebuildAllDevicesVendorFilters();
    }

    [RelayCommand]
    private async Task RefreshAllDevicesAsync()
    {
        if (IsLoadingAllDevices) return;
        IsLoadingAllDevices = true;
        try
        {
            List<StoredDeviceSummary> unique = await Task.Run(() => _historyRepo.GetAllUniqueDevices());
            var macSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ipSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var vendorSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            AllStoredDevices.Clear();
            SelectedAllDevice = null;
            foreach (StoredDeviceSummary summary in unique)
            {
                DiscoveredDevice model = summary.ToDiscoveredDevice();
                var vm = new DeviceItemViewModel(model)
                {
                    IsFavorite = IsMacFavorite(model.MacAddress),
                    SeenSessionsCount = summary.SessionCount
                };
                AllStoredDevices.Add(vm);

                if (!string.IsNullOrWhiteSpace(summary.MacAddress))
                    macSet.Add(summary.MacAddress);
                if (!string.IsNullOrWhiteSpace(summary.IpAddress))
                    ipSet.Add(summary.IpAddress);
                vendorSet.Add(NormalizeVendorName(summary.Vendor));
            }

            UniqueAllDevicesCount = AllStoredDevices.Count;
            UniqueMacsCount = macSet.Count;
            UniqueIpsCount = ipSet.Count;
            UniqueVendorsCount = vendorSet.Count;
            _allDevicesDirty = false;

            RebuildAllDevicesVendorFilters();
            RefreshAllDevicesViewAndCount();
        }
        catch (Exception ex)
        {
            _logger.Warn("History", "Failed loading unique stored devices.", ex);
            ShowBanner("Error", IsArabic
                ? $"تعذر تحميل قائمة الأجهزة الفريدة: {ex.Message}"
                : $"Failed loading unique stored devices: {ex.Message}");
        }
        finally
        {
            IsLoadingAllDevices = false;
        }
    }

    [RelayCommand]
    private void ClearAllDevicesFilters()
    {
        AllDevicesSearchText = string.Empty;
        SelectedAllDevicesVendorFilter = AllDevicesVendorFilters.FirstOrDefault(v => v.IsAll);
        GroupAllDevicesByVendor = false;
        ShowAllDevicesFavoritesOnly = false;
    }

    [RelayCommand]
    private void CopyAllDevicesFiltered()
    {
        List<DiscoveredDevice> toCopy = AllStoredDevicesView.Cast<DeviceItemViewModel>().Select(d => d.Model).ToList();
        if (toCopy.Count == 0)
        {
            ShowBanner("Info", IsArabic ? "لا توجد أجهزة مطابقة للنسخ." : "No matching devices to copy.");
            return;
        }

        string text = ReportExportService.FormatDevicesForClipboard(toCopy);
        _ui.CopyToClipboard(text);
        ShowBanner("Success", IsArabic
            ? $"تم نسخ {toCopy.Count} جهازاً فريداً إلى الحافظة."
            : $"Copied {toCopy.Count} unique devices to clipboard.");
    }

    private void RefreshAllDevicesViewAndCount()
    {
        AllStoredDevicesView.Refresh();
        AllDevicesFilteredCount = AllStoredDevicesView.Cast<object>().Count();
    }

    [RelayCommand]
    private async Task CompactDatabaseAsync()
    {
        if (IsScanning)
        {
            ShowBanner("Warning", IsArabic ? "أوقف الفحص قبل ضغط قاعدة البيانات." : "Stop the active scan before compacting the database.");
            return;
        }
        if (IsCompactingDb) return;

        IsCompactingDb = true;
        try
        {
            (long before, long after) = await Task.Run(() => _historyRepo.CompactDatabase());
            DatabaseSizeDisplay = FormatBytes(after);
            ShowBanner("Success", IsArabic
                ? $"تم ضغط قاعدة البيانات: {FormatBytes(before)} ← {FormatBytes(after)}"
                : $"Database compacted: {FormatBytes(before)} -> {FormatBytes(after)}");
        }
        catch (Exception ex)
        {
            _logger.Warn("History", "Failed compacting SQLite database.", ex);
            ShowBanner("Error", IsArabic ? $"فشل ضغط قاعدة البيانات: {ex.Message}" : $"Failed compacting database: {ex.Message}");
        }
        finally
        {
            IsCompactingDb = false;
        }
    }

    private void RefreshDatabaseSizeDisplay()
    {
        try
        {
            DatabaseSizeDisplay = FormatBytes(_historyRepo.GetDatabaseSizeBytes());
        }
        catch
        {
            DatabaseSizeDisplay = "-";
        }
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{(bytes / 1024.0).ToString("0.#", CultureInfo.InvariantCulture)} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{(bytes / (1024.0 * 1024.0)).ToString("0.0#", CultureInfo.InvariantCulture)} MB";
        return $"{(bytes / (1024.0 * 1024.0 * 1024.0)).ToString("0.00", CultureInfo.InvariantCulture)} GB";
    }

    [RelayCommand]
    private void LookupOui()
    {
        OuiLookupOutput = _ouiLookup.LookupVendor(OuiLookupInput);
    }

    [RelayCommand]
    private async Task ImportLocalOuiAsync()
    {
        string? path = _ui.ShowOpenFileDialog("Import Local OUI Database", "OUI Files (*.csv;*.txt)|*.csv;*.txt|All Files (*.*)|*.*");
        if (string.IsNullOrWhiteSpace(path)) return;

        try
        {
            IsOuiUpdating = true;
            int count = await _ouiLookup.ImportLocalFileAsync(path);
            _settings.LastOuiUpdateUtc = _ouiLookup.LastUpdatedUtc;
            _settings.CustomOuiFilePath = path;
            SaveSettingsBackground();
            RefreshOuiStats();
            ShowBanner("Success", IsArabic ? $"تم استيراد {count} سجل OUI بنجاح." : $"Imported {count} OUI records.");
        }
        catch (Exception ex)
        {
            ShowBanner("Error", ex.Message);
        }
        finally
        {
            IsOuiUpdating = false;
        }
    }

    [RelayCommand]
    private async Task UpdateOuiFromIeeeAsync()
    {
        try
        {
            IsOuiUpdating = true;
            int count = await _ouiLookup.UpdateFromOfficialIeeeAsync();
            _settings.LastOuiUpdateUtc = _ouiLookup.LastUpdatedUtc;
            SaveSettingsBackground();
            RefreshOuiStats();
            ShowBanner("Success", IsArabic ? $"تم تحديث قاعدة IEEE ({count} سجل)." : $"Updated OUI database from IEEE ({count} entries).");
        }
        catch (Exception ex)
        {
            ShowBanner("Error", IsArabic
                ? $"تعذر تحديث قاعدة OUI من الإنترنت: {ex.Message}"
                : $"Failed updating OUI from IEEE: {ex.Message}");
        }
        finally
        {
            IsOuiUpdating = false;
        }
    }

    [RelayCommand]
    private void OpenNpcapDownload() => _ui.OpenUrl(NpcapStatus.OfficialDownloadUrl);

    [RelayCommand]
    private void OpenNpcapDocs() => _ui.OpenUrl(NpcapStatus.OfficialDocsUrl);

    public string DeveloperName => "asydalwr";
    public string DeveloperGitHubUrl => "https://github.com/asydalwr";
    public string DeveloperPhone => "+967776797221";
    public string DeveloperInstagramHandle => "riv.m4";
    public string DeveloperFacebookHandle => "riv.m4";
    public string DeveloperTelegramHandle => "riv_m4";

    [RelayCommand]
    private void OpenGitHub() => _ui.OpenUrl(DeveloperGitHubUrl);

    [RelayCommand]
    private void OpenInstagram() => _ui.OpenUrl("https://instagram.com/riv.m4");

    [RelayCommand]
    private void OpenFacebook() => _ui.OpenUrl("https://facebook.com/riv.m4");

    [RelayCommand]
    private void OpenTelegram() => _ui.OpenUrl("https://t.me/riv_m4");

    [RelayCommand]
    private void CopyPhone()
    {
        _ui.CopyToClipboard(DeveloperPhone);
        ShowBanner("Info", IsArabic ? $"تم نسخ رقم الهاتف {DeveloperPhone}" : $"Copied phone {DeveloperPhone}");
    }

    [RelayCommand]
    private void RestartAsAdmin()
    {
        if (_ui.RestartAsAdministrator())
        {
            Application.Current?.Shutdown();
        }
    }

    [RelayCommand]
    private async Task BackupSettingsAsync()
    {
        string? path = _ui.ShowSaveFileDialog("Backup Settings", "JSON Files (*.json)|*.json", "h-arpscan-settings-backup.json");
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            await _settingsStore.ExportBackupAsync(_settings, path);
            ShowBanner("Success", IsArabic ? "تم حفظ النسخة الاحتياطية للإعدادات." : "Settings backup saved.");
        }
        catch (Exception ex)
        {
            _logger.Warn("Settings", "Backup export failed.", ex);
            ShowBanner("Error", IsArabic ? $"فشل النسخ الاحتياطي: {ex.Message}" : $"Settings backup failed: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task RestoreSettingsAsync()
    {
        if (IsScanning)
        {
            ShowBanner("Warning", IsArabic ? "أوقف الفحص قبل استعادة الإعدادات." : "Stop the active scan before restoring settings.");
            return;
        }

        string? path = _ui.ShowOpenFileDialog("Restore Settings", "JSON Files (*.json)|*.json");
        if (string.IsNullOrWhiteSpace(path)) return;
        try
        {
            _suppressSettingsSave = true;
            try
            {
                _settings = await _settingsStore.ImportBackupAsync(path);
                IsArabic = string.Equals(_settings.Language, "ar", StringComparison.OrdinalIgnoreCase);
                IsDarkTheme = !string.Equals(_settings.Theme, "Light", StringComparison.OrdinalIgnoreCase);
                TimeoutMs = _settings.DefaultTimeoutMs;
                Retries = _settings.DefaultRetries;
                PacketsPerSecond = _settings.DefaultPacketsPerSecond;
                EnableReverseDns = _settings.EnableReverseDnsByDefault;
                AutoRefreshOnNetworkChange = _settings.AutoRefreshOnNetworkChange;
                MaxHistorySessions = _settings.MaxHistorySessions;
                SyncFavoriteMacsFromSettings();
                DevicesView.Refresh();
                HistoryDevicesView.Refresh();
                RefreshAllDevicesViewAndCount();
                SavedProfiles.Clear();
                foreach (ScanProfile p in _settings.SavedProfiles)
                    SavedProfiles.Add(p);
            }
            finally
            {
                _suppressSettingsSave = false;
            }
            ShowBanner("Success", IsArabic ? "تمت استعادة الإعدادات." : "Settings restored.");
        }
        catch (Exception ex)
        {
            ShowBanner("Error", ex.Message);
        }
    }

    private ScanExecutionResult? GetExportableResult()
    {
        if (_lastResult is not null)
            return _lastResult;
        if (SelectedHistorySession is not null && HistoryDevices.Count > 0)
        {
            return new ScanExecutionResult
            {
                Summary = SelectedHistorySession.Model,
                Devices = HistoryDevices.Select(h => h.Model).ToList()
            };
        }
        return null;
    }

    private static string NormalizeVendorName(string? vendor)
        => string.IsNullOrWhiteSpace(vendor) ? "Unknown" : vendor.Trim();

    private static string StripMacSeparators(string value)
        => value.Replace(":", string.Empty)
                .Replace("-", string.Empty)
                .Replace(".", string.Empty)
                .Replace(" ", string.Empty);

    private static bool MatchesDeviceSearch(DeviceItemViewModel d, string query)
    {
        if (string.IsNullOrWhiteSpace(query))
            return true;

        string q = query.Trim();
        if (d.IpAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            d.MacDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            d.Vendor.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            d.Hostname.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            d.Notes.Contains(q, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string qHex = StripMacSeparators(q);
        if (qHex.Length >= 2)
        {
            string macHex = StripMacSeparators(d.MacDisplay);
            if (macHex.Contains(qHex, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private bool FilterDevice(object obj)
    {
        if (obj is not DeviceItemViewModel d) return false;

        if (SelectedDeviceFilter == DeviceFilterMode.ConflictsOnly && !d.HasConflict)
            return false;
        if (SelectedDeviceFilter == DeviceFilterMode.NewOnly && !d.IsNewDevice && d.Status != DeviceStatus.New)
            return false;
        if (SelectedDeviceFilter == DeviceFilterMode.FavoritesOnly && !d.IsFavorite)
            return false;
        if (SelectedVendorFilter is { IsAll: false } vf &&
            !string.Equals(NormalizeVendorName(d.Vendor), vf.Key, StringComparison.OrdinalIgnoreCase))
            return false;

        return MatchesDeviceSearch(d, SearchText);
    }

    private bool FilterHistoryDevice(object obj)
    {
        if (obj is not DeviceItemViewModel d) return false;

        if (ShowHistoryFavoritesOnly && !d.IsFavorite)
            return false;
        if (SelectedHistoryVendorFilter is { IsAll: false } vf &&
            !string.Equals(NormalizeVendorName(d.Vendor), vf.Key, StringComparison.OrdinalIgnoreCase))
            return false;

        return true;
    }

    private bool FilterAllStoredDevice(object obj)
    {
        if (obj is not DeviceItemViewModel d) return false;

        if (ShowAllDevicesFavoritesOnly && !d.IsFavorite)
            return false;
        if (SelectedAllDevicesVendorFilter is { IsAll: false } vf &&
            !string.Equals(NormalizeVendorName(d.Vendor), vf.Key, StringComparison.OrdinalIgnoreCase))
            return false;

        return MatchesDeviceSearch(d, AllDevicesSearchText);
    }

    private void RebuildVendorFilters()
        => SelectedVendorFilter = RebuildVendorFiltersFor(Devices, VendorFilters, SelectedVendorFilter);

    private void RebuildHistoryVendorFilters()
        => SelectedHistoryVendorFilter = RebuildVendorFiltersFor(HistoryDevices, HistoryVendorFilters, SelectedHistoryVendorFilter);

    private void RebuildAllDevicesVendorFilters()
        => SelectedAllDevicesVendorFilter = RebuildVendorFiltersFor(AllStoredDevices, AllDevicesVendorFilters, SelectedAllDevicesVendorFilter);

    private VendorFilterOption? RebuildVendorFiltersFor(
        ICollection<DeviceItemViewModel> source,
        ObservableCollection<VendorFilterOption> target,
        VendorFilterOption? currentSelected)
    {
        string? previousKey = currentSelected?.IsAll == false ? currentSelected.Key : null;
        string allLabel = IsArabic ? $"الكل ({source.Count})" : $"All ({source.Count})";

        var grouped = source
            .GroupBy(d => NormalizeVendorName(d.Vendor), StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var newItems = new List<VendorFilterOption>(grouped.Count + 1)
        {
            new VendorFilterOption { Key = "__ALL__", Label = allLabel, Count = source.Count, IsAll = true }
        };

        foreach (var g in grouped)
        {
            newItems.Add(new VendorFilterOption
            {
                Key = g.Key,
                Label = $"{g.Key} ({g.Count()})",
                Count = g.Count(),
                IsAll = false
            });
        }

        target.Clear();
        foreach (VendorFilterOption opt in newItems)
            target.Add(opt);

        return previousKey is not null
            ? target.FirstOrDefault(v => !v.IsAll && string.Equals(v.Key, previousKey, StringComparison.OrdinalIgnoreCase))
              ?? target.FirstOrDefault()
            : target.FirstOrDefault();
    }

    private void InsertSortedByIp(DeviceItemViewModel vm)
    {
        int count = Devices.Count;
        if (count == 0 || Devices[count - 1].IpNumeric <= vm.IpNumeric)
        {
            Devices.Add(vm);
            return;
        }

        int lo = 0, hi = count - 1;
        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            if (Devices[mid].IpNumeric <= vm.IpNumeric)
                lo = mid + 1;
            else
                hi = mid - 1;
        }
        Devices.Insert(lo, vm);
    }

    private void RefreshOuiStats()
    {
        OuiDatabaseStats stats = _ouiLookup.GetStats();
        OuiEntryCount = stats.EntryCount;
        OuiSourcePath = stats.ActiveSourcePath;
        DateTimeOffset? last = stats.LastUpdatedUtc ?? _settings.LastOuiUpdateUtc;
        OuiLastUpdatedDisplay = last.HasValue
            ? last.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
            : (IsArabic ? "قاعدة مدمجة" : "Embedded Seed");
    }

    private void SaveSettingsBackground()
    {
        AppSettings snapshot = _settings;
        _ = Task.Run(() =>
        {
            try { _settingsStore.Save(snapshot); }
            catch (Exception ex) { _logger.Warn("Settings", "Failed saving settings.", ex); }
        });
    }

    private void UpdatePrivilegeAndNpcapLabels()
    {
        NpcapStatusSummary = NpcapStatus.CanCapture
            ? (IsArabic ? $"جاهز ({NpcapStatus.Version})" : $"Ready ({NpcapStatus.Version})")
            : (NpcapStatus.IsInstalled ? NpcapStatus.DiagnosticCode : (IsArabic ? "غير مثبت" : "Not Installed"));

        PrivilegeStatusSummary = NpcapStatus.IsAdministrator
            ? (IsArabic ? "مسؤول (Admin)" : "Administrator")
            : (IsArabic ? "مستخدم قياسي" : "Standard User");
    }

    private void ShowBanner(string kind, string message)
    {
        NotificationKind = kind;
        NotificationMessage = message;
        HasNotification = true;
    }

    private void OnLogEntry(LogEntry entry)
    {
        if (_disposed) return;
        Dispatcher? dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.HasShutdownStarted || dispatcher.HasShutdownFinished)
            return;

        dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            if (_disposed) return;
            LogEntries.Add(entry);
            while (LogEntries.Count > 250)
                LogEntries.RemoveAt(0);
        });
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _logger.EntryLogged -= OnLogEntry;
        DetachScanHistoryHandlers();
        NetworkChange.NetworkAddressChanged -= OnNetworkEnvironmentChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
        try { _networkDebounceCts?.Cancel(); } catch (ObjectDisposedException) { }
        _networkDebounceCts?.Dispose();
        _networkDebounceCts = null;
        try { _scanCts?.Cancel(); } catch (ObjectDisposedException) { }
        _scanCts?.Dispose();
        _scanCts = null;
    }
}
