using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json.Serialization;

namespace WinArpExplorer.Core.Models;

public enum AdapterConnectionType
{
    Ethernet,
    WiFi,
    Virtual,
    Vpn,
    Bluetooth,
    Loopback,
    Other
}

public sealed class NetworkAdapterInfo
{
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string Manufacturer { get; init; } = "Unknown";
    public string MacAddress { get; init; } = string.Empty;
    [JsonIgnore]
    public byte[] MacBytes { get; init; } = Array.Empty<byte>();
    [JsonIgnore]
    public IPAddress? IPv4Address { get; init; }
    [JsonIgnore]
    public IPAddress? SubnetMask { get; init; }
    [JsonIgnore]
    public IPAddress? GatewayAddress { get; init; }
    public OperationalStatus OperationalStatus { get; init; }
    public long SpeedBps { get; init; }
    public AdapterConnectionType ConnectionType { get; init; }
    public string? NpcapDeviceName { get; init; }
    public string? NpcapDeviceDescription { get; init; }
    public uint NpcapFlags { get; init; }
    public bool IsSuitableForArpScan { get; init; }
    public string UnsuitabilityReasonCode { get; init; } = string.Empty;
    public string UnsuitabilityReason { get; init; } = string.Empty;

    public string IPv4Display => IPv4Address?.ToString() ?? "-";
    public string SubnetMaskDisplay => SubnetMask?.ToString() ?? "-";
    public string GatewayDisplay => GatewayAddress?.ToString() ?? "-";
    public string SpeedDisplay => SpeedBps > 0
        ? SpeedBps >= 1_000_000_000 ? $"{SpeedBps / 1_000_000_000.0:0.#} Gbps" : $"{SpeedBps / 1_000_000.0:0.#} Mbps"
        : "-";
    public string CidrDisplay
    {
        get
        {
            if (IPv4Address is null || SubnetMask is null) return "-";
            try
            {
                int prefix = WinArpExplorer.Core.Networking.CidrCalculator.SubnetMaskToPrefixLength(SubnetMask);
                var net = WinArpExplorer.Core.Networking.CidrCalculator.GetNetworkAddress(IPv4Address, prefix);
                return $"{net}/{prefix}";
            }
            catch (ArgumentException)
            {
                return $"{IPv4Address} ({SubnetMask})";
            }
        }
    }
}

public sealed class NpcapStatusInfo
{
    public bool IsInstalled { get; init; }
    public bool IsWpcapLoaded { get; init; }
    public bool IsPacketDllPresent { get; init; }
    public bool IsServiceRunning { get; init; }
    public string ServiceState { get; init; } = "Unknown";
    public string Version { get; init; } = "Not Installed";
    public string LibpcapVersionString { get; init; } = string.Empty;
    public string WpcapPath { get; init; } = string.Empty;
    public string PacketDllPath { get; init; } = string.Empty;
    public bool AdminOnlyMode { get; init; }
    public bool WinPcapCompatibleMode { get; init; }
    public bool IsAdministrator { get; init; }
    public bool CanCapture { get; init; }
    public int DetectedNpcapDevices { get; init; }
    public string DiagnosticMessage { get; init; } = string.Empty;
    public string DiagnosticCode { get; init; } = string.Empty;
    public string OfficialDownloadUrl => "https://npcap.com/#download";
    public string OfficialDocsUrl => "https://npcap.com/guide/";
}

public enum ScanScopeMode
{
    AutoLocalSubnet,
    ManualCidr,
    IpRange,
    SingleIp
}

public enum ScanMode
{
    /// <summary>Active ARP probing only (sends ARP Requests, listens for ARP Replies in target range).</summary>
    ActiveOnly,
    /// <summary>Self-contained C# Hybrid mode: active ARP probing and passive ARP sniffing (Requests + Replies + Gratuitous ARP) concurrently.</summary>
    Hybrid,
    /// <summary>Passive-only sniffing: transmits zero packets and discovers hosts from live ARP traffic.</summary>
    PassiveOnly
}

public sealed class ScanConfiguration
{
    public required NetworkAdapterInfo Adapter { get; init; }
    public ScanScopeMode ScopeMode { get; init; } = ScanScopeMode.AutoLocalSubnet;
    public ScanMode Mode { get; init; } = ScanMode.ActiveOnly;
    public string ManualCidr { get; init; } = string.Empty;
    public string RangeStartIp { get; init; } = string.Empty;
    public string RangeEndIp { get; init; } = string.Empty;
    public int TimeoutMs { get; init; } = 1200;
    public int Retries { get; init; } = 2;
    public int PacketsPerSecond { get; init; } = 250;
    /// <summary>
    /// Extra passive listen duration in seconds after active probes finish (Hybrid),
    /// or total sniff duration in seconds (PassiveOnly).
    /// </summary>
    public int PassiveListenSeconds { get; init; }
    /// <summary>
    /// In Hybrid/PassiveOnly modes, also record valid local-segment ARP senders outside the target range.
    /// </summary>
    public bool CaptureOutOfRangePassiveHosts { get; init; } = true;
    public bool EnableReverseDns { get; init; } = true;
    public bool AllowOutOfSubnetWithConfirmation { get; init; }
    /// <summary>
    /// When true, re-probes already discovered hosts on subsequent retry rounds to improve IP conflict detection.
    /// </summary>
    public bool ProbeDiscoveredOnRetry { get; init; }
    public string ProfileName { get; init; } = "Default";
}

public sealed class ArpFrame
{
    public required byte[] SourceMac { get; init; }
    public required byte[] DestinationMac { get; init; }
    public ushort EtherType { get; init; } = 0x0806;
    public ushort HardwareType { get; init; } = 1;
    public ushort ProtocolType { get; init; } = 0x0800;
    public byte HardwareAddressLength { get; init; } = 6;
    public byte ProtocolAddressLength { get; init; } = 4;
    public ushort Operation { get; init; } // 1 = Request, 2 = Reply
    public required byte[] SenderMac { get; init; }
    public required IPAddress SenderIp { get; init; }
    public required byte[] TargetMac { get; init; }
    public required IPAddress TargetIp { get; init; }
}

public enum DeviceStatus
{
    Online,
    New,
    Returned,
    Conflict,
    Disappeared
}

public sealed class DiscoveredDevice
{
    public required string IpAddress { get; init; }
    public uint IpNumeric { get; init; }
    public string MacAddress { get; set; } = string.Empty;
    public List<string> ConflictMacs { get; } = new();
    public bool HasIpConflict => ConflictMacs.Count > 0;
    public string Vendor { get; set; } = "Unknown";
    public string Hostname { get; set; } = string.Empty;
    public double ResponseTimeMs { get; set; }
    public string InterfaceName { get; init; } = string.Empty;
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; set; }
    public DeviceStatus Status { get; set; } = DeviceStatus.Online;
    public string Notes { get; set; } = string.Empty;
    public int ReplyCount { get; set; } = 1;
    public bool IsNewSincePreviousScan { get; set; }

    public string ConflictMacsDisplay => HasIpConflict
        ? string.Join(", ", new[] { MacAddress }.Concat(ConflictMacs).Distinct(StringComparer.OrdinalIgnoreCase))
        : MacAddress;
}

public sealed class StoredDeviceSummary
{
    public required string IpAddress { get; init; }
    public uint IpNumeric { get; init; }
    public string MacAddress { get; init; } = string.Empty;
    public string Vendor { get; init; } = "Unknown";
    public string Hostname { get; init; } = string.Empty;
    public string InterfaceName { get; init; } = string.Empty;
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; init; }
    public double ResponseTimeMs { get; init; }
    public int SessionCount { get; init; } = 1;
    public int TotalReplies { get; init; } = 1;
    public bool HadConflict { get; init; }
    public string Notes { get; init; } = string.Empty;

    public DiscoveredDevice ToDiscoveredDevice()
    {
        return new DiscoveredDevice
        {
            IpAddress = IpAddress,
            IpNumeric = IpNumeric,
            MacAddress = MacAddress,
            Vendor = string.IsNullOrWhiteSpace(Vendor) ? "Unknown" : Vendor,
            Hostname = Hostname,
            InterfaceName = InterfaceName,
            FirstSeenUtc = FirstSeenUtc,
            LastSeenUtc = LastSeenUtc,
            ResponseTimeMs = ResponseTimeMs,
            ReplyCount = TotalReplies,
            Status = HadConflict ? DeviceStatus.Conflict : DeviceStatus.Online,
            Notes = Notes
        };
    }
}

public enum ScanRunStatus
{
    Running,
    Paused,
    Completed,
    Cancelled,
    Failed
}

public sealed class ScanProgress
{
    public int TotalTargets { get; init; }
    public int ProbesSent { get; init; }
    public int CurrentRound { get; init; }
    public int TotalRounds { get; init; }
    public int DevicesFound { get; init; }
    public int ConflictsFound { get; init; }
    public double PercentComplete { get; init; }
    public ScanRunStatus State { get; init; }
    public string CurrentTargetIp { get; init; } = string.Empty;
    public TimeSpan Elapsed { get; init; }
}

public sealed class ScanSessionSummary
{
    public long Id { get; set; }
    public DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset CompletedAtUtc { get; set; }
    public TimeSpan Duration { get; set; }
    public string AdapterId { get; init; } = string.Empty;
    public string AdapterName { get; init; } = string.Empty;
    public string LocalIp { get; init; } = string.Empty;
    public string SubnetMask { get; init; } = string.Empty;
    public string GatewayIp { get; init; } = string.Empty;
    public string TargetRange { get; init; } = string.Empty;
    public int TotalTargetsScanned { get; set; }
    public int DevicesFound { get; set; }
    public int ConflictsFound { get; set; }
    public int NewDevicesCount { get; set; }
    public int DisappearedDevicesCount { get; set; }
    public ScanRunStatus Status { get; set; }
    public string ErrorMessage { get; set; } = string.Empty;
}

public sealed class ScanExecutionResult
{
    public required ScanSessionSummary Summary { get; init; }
    public required IReadOnlyList<DiscoveredDevice> Devices { get; init; }
    public ScanComparisonResult? ComparisonWithPrevious { get; set; }
}

public sealed class ScanComparisonResult
{
    public long? PreviousSessionId { get; init; }
    public DateTimeOffset? PreviousSessionUtc { get; init; }
    public IReadOnlyList<DiscoveredDevice> NewDevices { get; init; } = Array.Empty<DiscoveredDevice>();
    public IReadOnlyList<DiscoveredDevice> DisappearedDevices { get; init; } = Array.Empty<DiscoveredDevice>();
    public IReadOnlyList<(DiscoveredDevice Current, string PreviousMac)> ChangedMacDevices { get; init; } = Array.Empty<(DiscoveredDevice, string)>();
    public IReadOnlyList<DiscoveredDevice> UnchangedDevices { get; init; } = Array.Empty<DiscoveredDevice>();
}

public sealed class ScanProfile
{
    public string Name { get; set; } = "Default";
    public ScanScopeMode ScopeMode { get; set; } = ScanScopeMode.AutoLocalSubnet;
    public ScanMode Mode { get; set; } = ScanMode.ActiveOnly;
    public string ManualCidr { get; set; } = string.Empty;
    public string RangeStartIp { get; set; } = string.Empty;
    public string RangeEndIp { get; set; } = string.Empty;
    public int TimeoutMs { get; set; } = 1200;
    public int Retries { get; set; } = 2;
    public int PacketsPerSecond { get; set; } = 250;
    public int PassiveListenSeconds { get; set; }
    public bool EnableReverseDns { get; set; } = true;
}

public sealed class AppSettings
{
    public string Language { get; set; } = "ar";
    public string Theme { get; set; } = "Dark";
    public int DefaultTimeoutMs { get; set; } = 1200;
    public int DefaultRetries { get; set; } = 2;
    public int DefaultPacketsPerSecond { get; set; } = 250;
    public bool EnableReverseDnsByDefault { get; set; } = true;
    public int LargeRangeWarningThreshold { get; set; } = 1024;
    public int MaxAllowedHosts { get; set; } = 65536;
    public int MaxHistorySessions { get; set; } = 50;
    public string? LastSelectedAdapterId { get; set; }
    public DateTimeOffset? LastOuiUpdateUtc { get; set; }
    public string? CustomOuiFilePath { get; set; }
    public bool AutoRefreshOnNetworkChange { get; set; } = true;
    public Dictionary<string, string> OriginalMacBackups { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<FavoriteMacEntry> FavoriteMacs { get; set; } = new();
    public List<ScanProfile> SavedProfiles { get; set; } = new()
    {
        new ScanProfile { Name = "Quick Scan", TimeoutMs = 700, Retries = 1, PacketsPerSecond = 500, EnableReverseDns = false },
        new ScanProfile { Name = "Standard Scan", TimeoutMs = 1200, Retries = 2, PacketsPerSecond = 250, EnableReverseDns = true },
        new ScanProfile { Name = "Detailed Scan", TimeoutMs = 2500, Retries = 3, PacketsPerSecond = 150, EnableReverseDns = true }
    };
}

public sealed class FavoriteMacEntry
{
    public string MacAddress { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public string Vendor { get; set; } = string.Empty;
    public DateTimeOffset SavedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    [JsonIgnore]
    public string DisplayText => string.IsNullOrWhiteSpace(Label)
        ? MacAddress
        : $"{Label} — {MacAddress}";
}

public enum MacChangeStatus
{
    AppliedExact,
    RejectedByDriver,
    RestoredOriginal,
    ElevationRequired,
    InvalidInput,
    AdapterNotFound,
    UnsupportedPlatform,
    Error
}

public sealed class MacChangeResult
{
    public MacChangeStatus Status { get; init; }
    public string AdapterId { get; init; } = string.Empty;
    public string AdapterName { get; init; } = string.Empty;
    public string RequestedMac { get; init; } = string.Empty;
    public string ActualMac { get; init; } = string.Empty;
    public string SuggestedLaaMac { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;
    public bool IsSuccess => Status is MacChangeStatus.AppliedExact or MacChangeStatus.RestoredOriginal;
}
