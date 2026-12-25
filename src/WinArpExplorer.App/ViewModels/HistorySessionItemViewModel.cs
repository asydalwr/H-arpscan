using CommunityToolkit.Mvvm.ComponentModel;
using WinArpExplorer.Core.Models;

namespace WinArpExplorer.App.ViewModels;

public sealed partial class HistorySessionItemViewModel : ObservableObject
{
    public ScanSessionSummary Model { get; }

    public HistorySessionItemViewModel(ScanSessionSummary model)
    {
        Model = model;
    }

    public long Id => Model.Id;
    public DateTimeOffset StartedAtUtc => Model.StartedAtUtc;
    public string AdapterName => Model.AdapterName;
    public string TargetRange => Model.TargetRange;
    public int DevicesFound => Model.DevicesFound;
    public int TotalTargetsScanned => Model.TotalTargetsScanned;
    public int ConflictsFound => Model.ConflictsFound;
    public int NewDevicesCount => Model.NewDevicesCount;
    public int DisappearedDevicesCount => Model.DisappearedDevicesCount;
    public ScanRunStatus Status => Model.Status;

    [ObservableProperty] private bool _isSelected;
}
