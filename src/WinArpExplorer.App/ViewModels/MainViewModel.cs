using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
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
    OuiExport,
    Diagnostics,
    About
}

public enum DeviceFilterMode
{
    All,
    ConflictsOnly,
    NewOnly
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

    private AppSettings _settings;
    private CancellationTokenSource? _scanCts;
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
        IUiPlatformService ui)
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

        _settings = _settingsStore.Load();
        _isArabic = string.Equals(_settings.Language, "ar", StringComparison.OrdinalIgnoreCase);
        _isDarkTheme = !string.Equals(_settings.Theme, "Light", StringComparison.OrdinalIgnoreCase);
        _currentFlowDirection = _isArabic ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        _timeoutMs = _settings.DefaultTimeoutMs;
        _retries = _settings.DefaultRetries;
        _packetsPerSecond = _settings.DefaultPacketsPerSecond;
        _enableReverseDns = _settings.EnableReverseDnsByDefault;

        DevicesView = CollectionViewSource.GetDefaultView(Devices);
        DevicesView.Filter = FilterDevice;

        foreach (ScanProfile p in _settings.SavedProfiles)
            SavedProfiles.Add(p);

        foreach (LogEntry entry in _logger.GetRecentEntries(150))
            LogEntries.Add(entry);

        _logger.EntryLogged += OnLogEntry;

        _ui.ApplyThemeAndLanguage(_isDarkTheme, _isArabic);
        RefreshOuiStats();
        _ = InitializeAsync();
    }

    private async Task InitializeAsync()
    {
        try
        {
            Task historyTask = RefreshHistoryAsync();
            await RefreshDiagnosticsAsync();
            await RefreshAdaptersAsync();
            await historyTask;
        }
        catch (Exception ex)
        {
            _logger.Warn("UI", "Initial background load encountered an error.", ex);
        }
    }

    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = new();
    public ObservableCollection<DeviceItemViewModel> Devices { get; } = new();
    public ICollectionView DevicesView { get; }
    public ObservableCollection<ScanSessionSummary> ScanHistory { get; } = new();
    public ObservableCollection<DeviceItemViewModel> HistoryDevices { get; } = new();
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
    [ObservableProperty] private DeviceItemViewModel? _selectedDevice;

    // History & Diff
    [ObservableProperty] private ScanSessionSummary? _selectedHistorySession;
    [ObservableProperty] private string _comparisonSummaryText = string.Empty;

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

    partial void OnIsArabicChanged(bool value)
    {
        CurrentFlowDirection = value ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        _settings.Language = value ? "ar" : "en";
        if (!_suppressSettingsSave)
            SaveSettingsBackground();
        _ui.ApplyThemeAndLanguage(IsDarkTheme, value);
        UpdatePrivilegeAndNpcapLabels();
        RefreshOuiStats();
    }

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

    partial void OnSelectedHistorySessionChanged(ScanSessionSummary? value)
    {
        HistoryDevices.Clear();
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
            HistoryDevices.Clear();
            foreach (DiscoveredDevice dev in list)
                HistoryDevices.Add(new DeviceItemViewModel(dev));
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
    private async Task RefreshAdaptersAsync()
    {
        string? prevId = SelectedAdapter?.Id ?? _settings.LastSelectedAdapterId;
        (IReadOnlyList<NetworkAdapterInfo> list, string? warn) = await Task.Run(() =>
        {
            IReadOnlyList<NetworkAdapterInfo> discovered = _adapterService.DiscoverAdapters(out string? w);
            return (discovered, w);
        });

        _suppressAdapterSave = true;
        try
        {
            Adapters.Clear();
            foreach (NetworkAdapterInfo a in list)
                Adapters.Add(a);

            SelectedAdapter = Adapters.FirstOrDefault(a => a.Id == prevId && a.IsSuitableForArpScan)
                              ?? Adapters.FirstOrDefault(a => a.IsSuitableForArpScan)
                              ?? Adapters.FirstOrDefault();
        }
        finally
        {
            _suppressAdapterSave = false;
        }

        if (!string.IsNullOrWhiteSpace(warn))
        {
            ShowBanner("Warning", warn);
        }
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
                        vm = new DeviceItemViewModel(dev);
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
        ShowBanner("Info", IsArabic ? $"تم نسخ {target.MacDisplay}" : $"Copied {target.MacDisplay}");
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
    private void OpenDeviceDetails(DeviceItemViewModel? item)
    {
        DeviceItemViewModel? target = item ?? SelectedDevice;
        if (target is null) return;
        _ui.ShowDeviceDetails(target, IsArabic);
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

    [RelayCommand]
    private async Task RefreshHistoryAsync()
    {
        try
        {
            List<ScanSessionSummary> sessions = await Task.Run(() => _historyRepo.GetRecentSessions(50));
            ScanHistory.Clear();
            foreach (ScanSessionSummary s in sessions)
                ScanHistory.Add(s);
        }
        catch (Exception ex)
        {
            _logger.Warn("History", "Failed loading scan history.", ex);
            ShowBanner("Error", IsArabic ? $"تعذر قراءة السجل: {ex.Message}" : $"Failed loading history: {ex.Message}");
        }
    }

    [RelayCommand]
    private async Task DeleteHistorySessionAsync(ScanSessionSummary? session)
    {
        ScanSessionSummary? target = session ?? SelectedHistorySession;
        if (target is null) return;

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
                HistoryDevices.Clear();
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
                Summary = SelectedHistorySession,
                Devices = HistoryDevices.Select(h => h.Model).ToList()
            };
        }
        return null;
    }

    private bool FilterDevice(object obj)
    {
        if (obj is not DeviceItemViewModel d) return false;

        if (SelectedDeviceFilter == DeviceFilterMode.ConflictsOnly && !d.HasConflict)
            return false;
        if (SelectedDeviceFilter == DeviceFilterMode.NewOnly && !d.IsNewDevice && d.Status != DeviceStatus.New)
            return false;

        if (string.IsNullOrWhiteSpace(SearchText))
            return true;

        string q = SearchText.Trim();
        return d.IpAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               d.MacDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               d.Vendor.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               d.Hostname.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               d.Notes.Contains(q, StringComparison.OrdinalIgnoreCase);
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
        try { _scanCts?.Cancel(); } catch (ObjectDisposedException) { }
        _scanCts?.Dispose();
        _scanCts = null;
    }
}
