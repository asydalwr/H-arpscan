using CommunityToolkit.Mvvm.ComponentModel;
using WinArpExplorer.Core.Models;

namespace WinArpExplorer.App.ViewModels;

public sealed partial class DeviceItemViewModel : ObservableObject
{
    public DiscoveredDevice Model { get; }

    public DeviceItemViewModel(DiscoveredDevice model)
    {
        Model = model;
        SyncFromModel();
    }

    public string IpAddress => Model.IpAddress;
    public uint IpNumeric => Model.IpNumeric;
    public string InterfaceName => Model.InterfaceName;
    public DateTimeOffset FirstSeenUtc => Model.FirstSeenUtc;
    public string FirstSeenLocal => Model.FirstSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);

    [ObservableProperty] private string _macDisplay = string.Empty;
    [ObservableProperty] private string _vendor = string.Empty;
    [ObservableProperty] private string _hostname = string.Empty;
    [ObservableProperty] private double _responseTimeMs;
    [ObservableProperty] private string _responseTimeDisplay = string.Empty;
    [ObservableProperty] private string _lastSeenLocal = string.Empty;
    [ObservableProperty] private DeviceStatus _status;
    [ObservableProperty] private string _notes = string.Empty;
    [ObservableProperty] private int _replyCount;
    [ObservableProperty] private bool _hasConflict;
    [ObservableProperty] private bool _isNewDevice;
    [ObservableProperty] private bool _isSelected;
    [ObservableProperty] private bool _isFavorite;
    [ObservableProperty] private int _seenSessionsCount = 1;

    public void SyncFromModel()
    {
        MacDisplay = Model.ConflictMacsDisplay;
        Vendor = Model.Vendor;
        Hostname = string.IsNullOrWhiteSpace(Model.Hostname) ? "-" : Model.Hostname;
        ResponseTimeMs = Model.ResponseTimeMs;
        ResponseTimeDisplay = $"{Model.ResponseTimeMs.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture)} ms";
        LastSeenLocal = Model.LastSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
        Status = Model.Status;
        Notes = Model.Notes;
        ReplyCount = Model.ReplyCount;
        HasConflict = Model.HasIpConflict;
        IsNewDevice = Model.IsNewSincePreviousScan;
    }
}
