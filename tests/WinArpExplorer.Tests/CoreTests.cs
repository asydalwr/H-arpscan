using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using WinArpExplorer.Core.Export;
using WinArpExplorer.Core.Models;
using WinArpExplorer.Core.Networking;
using WinArpExplorer.Core.Npcap;
using WinArpExplorer.Core.Oui;
using WinArpExplorer.Core.Scanning;
using WinArpExplorer.Core.Storage;

namespace WinArpExplorer.Tests;

public sealed class MockPacketCaptureProvider : IPacketCaptureProvider
{
    public bool Available { get; set; } = true;
    public string? UnavailableMessage { get; set; } = "Npcap not installed.";
    public Exception? OpenLiveException { get; set; }
    public List<NpcapDeviceInfo> Devices { get; } = new()
    {
        new NpcapDeviceInfo { Name = @"\Device\NPF_{11111111-1111-1111-1111-111111111111}", Description = "Mock Adapter", Flags = 6 }
    };
    public MockPacketCaptureAdapter? LastCreatedAdapter { get; private set; }
    public Func<MockPacketCaptureAdapter>? AdapterFactory { get; set; }

    public bool IsAvailable(out string? errorMessage)
    {
        errorMessage = Available ? null : UnavailableMessage;
        return Available;
    }

    public IReadOnlyList<NpcapDeviceInfo> ListDevices()
    {
        if (!Available) throw new NpcapUnavailableException(UnavailableMessage ?? "Unavailable");
        return Devices;
    }

    public IPacketCaptureAdapter OpenLive(string deviceName, int snapLength = 65535, bool promiscuous = true, int readTimeoutMs = 50)
    {
        if (!Available) throw new NpcapUnavailableException(UnavailableMessage ?? "Unavailable");
        if (OpenLiveException is not null) throw OpenLiveException;
        LastCreatedAdapter = AdapterFactory?.Invoke() ?? new MockPacketCaptureAdapter(deviceName);
        return LastCreatedAdapter;
    }
}

public sealed class MockPacketCaptureAdapter : IPacketCaptureAdapter
{
    private readonly ConcurrentQueue<byte[]> _incoming = new();
    public List<byte[]> SentFrames { get; } = new();
    public string? AppliedFilter { get; private set; }
    public bool BreakLoopCalled { get; private set; }
    public bool Disposed { get; private set; }
    public Action<byte[], MockPacketCaptureAdapter>? OnPacketSent { get; set; }
    public Exception? SendException { get; set; }

    public MockPacketCaptureAdapter(string deviceName, int dataLinkType = 1)
    {
        DeviceName = deviceName;
        DataLinkType = dataLinkType;
    }

    public string DeviceName { get; }
    public int DataLinkType { get; }

    public void EnqueueIncoming(byte[] frame) => _incoming.Enqueue(frame);

    public void SetBpfFilter(string filterExpression) => AppliedFilter = filterExpression;

    public void SendPacket(ReadOnlySpan<byte> frame)
    {
        if (SendException is not null) throw SendException;
        byte[] copy = frame.ToArray();
        SentFrames.Add(copy);
        OnPacketSent?.Invoke(copy, this);
    }

    public PacketReadStatus TryReadNextPacket(out byte[]? packetData)
    {
        if (BreakLoopCalled || Disposed)
        {
            packetData = null;
            return PacketReadStatus.BreakLoop;
        }

        if (_incoming.TryDequeue(out byte[]? pkt))
        {
            packetData = pkt;
            return PacketReadStatus.PacketRead;
        }

        Thread.Sleep(5);
        packetData = null;
        return PacketReadStatus.Timeout;
    }

    public void BreakLoop() => BreakLoopCalled = true;

    public void Dispose()
    {
        Disposed = true;
        BreakLoopCalled = true;
    }
}

public sealed class CoreTests
{
    private static NetworkAdapterInfo CreateMockAdapter(string ip = "192.168.10.5", string mask = "255.255.255.0")
    {
        return new NetworkAdapterInfo
        {
            Id = "{11111111-1111-1111-1111-111111111111}",
            Name = "Mock Ethernet",
            Description = "Mock Intel Adapter",
            MacAddress = "00:11:22:33:44:55",
            MacBytes = new byte[] { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 },
            IPv4Address = IPAddress.Parse(ip),
            SubnetMask = IPAddress.Parse(mask),
            GatewayAddress = IPAddress.Parse("192.168.10.1"),
            OperationalStatus = OperationalStatus.Up,
            ConnectionType = AdapterConnectionType.Ethernet,
            NpcapDeviceName = @"\Device\NPF_{11111111-1111-1111-1111-111111111111}",
            IsSuitableForArpScan = true,
            UnsuitabilityReasonCode = "READY"
        };
    }

    private static byte[] BuildMockArpReply(byte[] senderMac, IPAddress senderIp, byte[] targetMac, IPAddress targetIp)
    {
        byte[] buf = new byte[60];
        Array.Copy(targetMac, 0, buf, 0, 6);
        Array.Copy(senderMac, 0, buf, 6, 6);
        buf[12] = 0x08; buf[13] = 0x06; // ARP
        buf[14] = 0x00; buf[15] = 0x01; // HType Ethernet
        buf[16] = 0x08; buf[17] = 0x00; // PType IPv4
        buf[18] = 6; buf[19] = 4;       // HLen, PLen
        buf[20] = 0x00; buf[21] = 0x02; // Reply
        Array.Copy(senderMac, 0, buf, 22, 6);
        senderIp.TryWriteBytes(buf.AsSpan(28, 4), out _);
        Array.Copy(targetMac, 0, buf, 32, 6);
        targetIp.TryWriteBytes(buf.AsSpan(38, 4), out _);
        return buf;
    }

    [Fact]
    public void CidrToRange_Slash24_ExcludesNetworkAndBroadcast()
    {
        TargetCalculationResult res = CidrCalculator.CalculateFromCidr("192.168.1.45/24");
        Assert.True(res.IsSuccess);
        Assert.Equal("192.168.1.0", res.NetworkAddress?.ToString());
        Assert.Equal("192.168.1.255", res.BroadcastAddress?.ToString());
        Assert.Equal(254, res.Targets.Count);
        Assert.Equal("192.168.1.1", res.Targets[0].ToString());
        Assert.Equal("192.168.1.254", res.Targets[^1].ToString());
    }

    [Fact]
    public void CidrToRange_Slash31AndSlash32_EdgeCasesHandled()
    {
        TargetCalculationResult r31 = CidrCalculator.CalculateFromCidr("10.0.0.0/31");
        Assert.True(r31.IsSuccess);
        Assert.Equal(2, r31.Targets.Count);
        Assert.Equal("10.0.0.0", r31.Targets[0].ToString());
        Assert.Equal("10.0.0.1", r31.Targets[1].ToString());

        TargetCalculationResult r32 = CidrCalculator.CalculateFromCidr("10.0.0.55/32");
        Assert.True(r32.IsSuccess);
        Assert.Equal(1, r32.Targets.Count);
        Assert.Equal("10.0.0.55", r32.Targets[0].ToString());
    }

    [Fact]
    public void NetworkAndBroadcastAndMaskValidation_WorkCorrectly()
    {
        IPAddress ip = IPAddress.Parse("172.16.45.200");
        IPAddress mask = IPAddress.Parse("255.255.252.0");
        int prefix = CidrCalculator.SubnetMaskToPrefixLength(mask);
        Assert.Equal(22, prefix);
        Assert.Equal("172.16.44.0", CidrCalculator.GetNetworkAddress(ip, prefix).ToString());
        Assert.Equal("172.16.47.255", CidrCalculator.GetBroadcastAddress(ip, prefix).ToString());
        Assert.Throws<ArgumentException>(() => CidrCalculator.SubnetMaskToPrefixLength(IPAddress.Parse("255.0.255.0")));
    }

    [Fact]
    public void IpValidation_RejectsInvalidAndUnsafeIpsAndOutOfSubnetWithoutConfirmation()
    {
        Assert.False(CidrCalculator.TryParseStrictIPv4("192.168.01.1", out _));
        Assert.False(CidrCalculator.TryParseStrictIPv4("192.168.1.999", out _));
        Assert.False(CidrCalculator.TryParseStrictIPv4("192.168.1", out _));
        Assert.True(CidrCalculator.TryParseStrictIPv4("192.168.1.10", out _));

        Assert.False(CidrCalculator.CalculateFromSingleIp("127.0.0.1").IsSuccess);
        Assert.False(CidrCalculator.CalculateFromSingleIp("224.0.0.1").IsSuccess);
        Assert.False(CidrCalculator.CalculateFromCidr("8.8.8.0/8").IsSuccess);

        var cfg = new ScanConfiguration
        {
            Adapter = CreateMockAdapter("192.168.10.5", "255.255.255.0"),
            ScopeMode = ScanScopeMode.ManualCidr,
            ManualCidr = "192.168.99.0/29",
            AllowOutOfSubnetWithConfirmation = false
        };
        // Check JSON serialization of NetworkAdapterInfo does not throw on IPv4 IPAddress.ScopeId
        string adapterJson = JsonSerializer.Serialize(CreateMockAdapter());
        Assert.Contains("192.168.10.5", adapterJson);

        TargetCalculationResult blocked = CidrCalculator.BuildTargetsForConfiguration(cfg);
        Assert.False(blocked.IsSuccess);
        Assert.Equal("OUT_OF_SUBNET_REQUIRES_CONFIRMATION", blocked.ErrorCode);
    }

    [Fact]
    public void BuildAndParseArpFrames_ValidAndVlanAndMalformed()
    {
        byte[] srcMac = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
        IPAddress srcIp = IPAddress.Parse("192.168.10.5");
        IPAddress dstIp = IPAddress.Parse("192.168.10.1");

        byte[] req = ArpPacketCodec.BuildArpRequestFrame(srcMac, srcIp, dstIp, padTo60Bytes: true);
        Assert.Equal(60, req.Length);
        Assert.True(ArpPacketCodec.TryParseArpFrame(req, out ArpFrame? parsedReq));
        Assert.NotNull(parsedReq);
        Assert.Equal(ArpPacketCodec.OperationRequest, parsedReq!.Operation);
        Assert.Equal("00:11:22:33:44:55", ArpPacketCodec.FormatMac(parsedReq.SenderMac));
        Assert.Equal("192.168.10.1", parsedReq.TargetIp.ToString());

        byte[] reply = BuildMockArpReply(new byte[] { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF }, dstIp, srcMac, srcIp);
        Assert.True(ArpPacketCodec.TryParseArpFrame(reply, out ArpFrame? parsedReply));
        Assert.Equal(ArpPacketCodec.OperationReply, parsedReply!.Operation);
        Assert.Equal("AA:BB:CC:DD:EE:FF", ArpPacketCodec.FormatMac(parsedReply.SenderMac));

        // Non-ARP EtherType rejected
        reply[12] = 0x08; reply[13] = 0x00;
        Assert.False(ArpPacketCodec.TryParseArpFrame(reply, out _));

        // Truncated frame rejected
        Assert.False(ArpPacketCodec.TryParseArpFrame(reply.AsSpan(0, 20), out _));
    }

    [Fact]
    public async Task ScanEngine_HandlesRepliesDuplicatesAndIpConflictsAndDisposes()
    {
        var provider = new MockPacketCaptureProvider();
        byte[] gwMac = { 0x00, 0x50, 0x56, 0xAA, 0xBB, 0x01 };
        byte[] conflictMac = { 0xB8, 0x27, 0xEB, 0x01, 0x02, 0x03 };
        var adapterInfo = CreateMockAdapter();

        provider.AdapterFactory = () =>
        {
            var mock = new MockPacketCaptureAdapter(adapterInfo.NpcapDeviceName!);
            mock.OnPacketSent = (frame, m) =>
            {
                if (ArpPacketCodec.TryParseArpFrame(frame, out ArpFrame? req) && req is not null)
                {
                    if (req.TargetIp.ToString() == "192.168.10.1")
                    {
                        // Duplicate reply + conflicting MAC reply
                        m.EnqueueIncoming(BuildMockArpReply(gwMac, req.TargetIp, adapterInfo.MacBytes, adapterInfo.IPv4Address!));
                        m.EnqueueIncoming(BuildMockArpReply(gwMac, req.TargetIp, adapterInfo.MacBytes, adapterInfo.IPv4Address!));
                        m.EnqueueIncoming(BuildMockArpReply(conflictMac, req.TargetIp, adapterInfo.MacBytes, adapterInfo.IPv4Address!));
                    }
                }
            };
            return mock;
        };

        var oui = new OuiLookupService(localOuiFilePath: Path.Combine(Path.GetTempPath(), $"oui-test-{Guid.NewGuid()}.csv"));
        var engine = new ArpScanEngine(provider, oui);
        var cfg = new ScanConfiguration
        {
            Adapter = adapterInfo,
            ScopeMode = ScanScopeMode.ManualCidr,
            ManualCidr = "192.168.10.0/29",
            TimeoutMs = 150,
            Retries = 1,
            PacketsPerSecond = 500,
            EnableReverseDns = false
        };

        ScanExecutionResult result = await engine.ExecuteScanAsync(cfg);
        Assert.Equal(ScanRunStatus.Completed, result.Summary.Status);
        Assert.Equal(1, result.Devices.Count);
        Assert.True(result.Devices[0].HasIpConflict);
        Assert.Equal(DeviceStatus.Conflict, result.Devices[0].Status);
        Assert.Equal(3, result.Devices[0].ReplyCount);
        Assert.Contains("B8:27:EB:01:02:03", result.Devices[0].ConflictMacsDisplay);
        Assert.Equal("arp", provider.LastCreatedAdapter!.AppliedFilter);
        Assert.True(provider.LastCreatedAdapter.Disposed);
    }

    [Fact]
    public async Task ScanEngine_Cancellation_AbortsCleanlyAndReleasesResources()
    {
        var provider = new MockPacketCaptureProvider();
        var adapterInfo = CreateMockAdapter();
        var engine = new ArpScanEngine(provider, new OuiLookupService());
        using var cts = new CancellationTokenSource();

        provider.AdapterFactory = () =>
        {
            var mock = new MockPacketCaptureAdapter(adapterInfo.NpcapDeviceName!);
            mock.OnPacketSent = (_, _) =>
            {
                if (mock.SentFrames.Count >= 3) cts.Cancel();
            };
            return mock;
        };

        var cfg = new ScanConfiguration
        {
            Adapter = adapterInfo,
            ScopeMode = ScanScopeMode.ManualCidr,
            ManualCidr = "192.168.10.0/24",
            TimeoutMs = 500,
            Retries = 1,
            PacketsPerSecond = 200,
            EnableReverseDns = false
        };

        ScanExecutionResult res = await engine.ExecuteScanAsync(cfg, cancellationToken: cts.Token);
        Assert.Equal(ScanRunStatus.Cancelled, res.Summary.Status);
        Assert.True(provider.LastCreatedAdapter!.BreakLoopCalled);
        Assert.True(provider.LastCreatedAdapter.Disposed);
    }

    [Fact]
    public async Task ScanEngine_PauseResumeAndCancelWhilePaused_DoesNotHang()
    {
        var provider = new MockPacketCaptureProvider();
        var adapterInfo = CreateMockAdapter();
        var engine = new ArpScanEngine(provider, new OuiLookupService());
        using var cts = new CancellationTokenSource();
        var pausedEntered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        provider.AdapterFactory = () =>
        {
            var mock = new MockPacketCaptureAdapter(adapterInfo.NpcapDeviceName!);
            mock.OnPacketSent = (_, _) =>
            {
                if (mock.SentFrames.Count == 2 && !engine.IsPaused)
                {
                    engine.Pause();
                    pausedEntered.TrySetResult(true);
                }
            };
            return mock;
        };

        var cfg = new ScanConfiguration
        {
            Adapter = adapterInfo,
            ScopeMode = ScanScopeMode.ManualCidr,
            ManualCidr = "192.168.10.0/28",
            TimeoutMs = 200,
            Retries = 1,
            PacketsPerSecond = 200,
            EnableReverseDns = false
        };

        Task<ScanExecutionResult> scanTask = engine.ExecuteScanAsync(cfg, cancellationToken: cts.Token);
        await pausedEntered.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.True(engine.IsPaused);

        // Resume, then cancel shortly after to verify both transitions cleanly unblock
        engine.Resume();
        Assert.False(engine.IsPaused);
        await Task.Delay(30);
        cts.Cancel();

        ScanExecutionResult res = await scanTask.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(ScanRunStatus.Cancelled, res.Summary.Status);
        Assert.True(provider.LastCreatedAdapter!.Disposed);
    }

    [Fact]
    public async Task ScanEngine_HandlesNpcapMissingAndAccessDeniedAndSendException()
    {
        var adapterInfo = CreateMockAdapter();
        var oui = new OuiLookupService();
        var cfg = new ScanConfiguration
        {
            Adapter = adapterInfo,
            ScopeMode = ScanScopeMode.SingleIp,
            ManualCidr = "192.168.10.1",
            TimeoutMs = 100,
            Retries = 1,
            PacketsPerSecond = 100,
            EnableReverseDns = false
        };

        // 1. Npcap not installed
        var missingProvider = new MockPacketCaptureProvider { Available = false, UnavailableMessage = "wpcap.dll missing" };
        var engineMissing = new ArpScanEngine(missingProvider, oui);
        await Assert.ThrowsAsync<NpcapUnavailableException>(() => engineMissing.ExecuteScanAsync(cfg));

        // 2. Access denied
        var deniedProvider = new MockPacketCaptureProvider
        {
            OpenLiveException = new NpcapAccessDeniedException("Admin privileges required.")
        };
        var engineDenied = new ArpScanEngine(deniedProvider, oui);
        await Assert.ThrowsAsync<NpcapAccessDeniedException>(() => engineDenied.ExecuteScanAsync(cfg));

        // 3. Send failure disposes handle cleanly
        var sendFailProvider = new MockPacketCaptureProvider
        {
            AdapterFactory = () => new MockPacketCaptureAdapter(adapterInfo.NpcapDeviceName!)
            {
                SendException = new NpcapAdapterException("Link went down")
            }
        };
        var engineFail = new ArpScanEngine(sendFailProvider, oui);
        await Assert.ThrowsAsync<NpcapAdapterException>(() => engineFail.ExecuteScanAsync(cfg));
        Assert.True(sendFailProvider.LastCreatedAdapter!.Disposed);
    }

    [Fact]
    public async Task ExportCsvJsonHtml_ProducesValidFiles()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"winarp-exp-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var result = new ScanExecutionResult
            {
                Summary = new ScanSessionSummary
                {
                    Id = 1,
                    StartedAtUtc = DateTimeOffset.UtcNow,
                    CompletedAtUtc = DateTimeOffset.UtcNow,
                    Duration = TimeSpan.FromSeconds(1.5),
                    AdapterName = "Mock Wi-Fi",
                    LocalIp = "192.168.10.5",
                    SubnetMask = "255.255.255.0",
                    GatewayIp = "192.168.10.1",
                    TargetRange = "192.168.10.0/24",
                    TotalTargetsScanned = 254,
                    DevicesFound = 1,
                    Status = ScanRunStatus.Completed
                },
                Devices = new[]
                {
                    new DiscoveredDevice
                    {
                        IpAddress = "192.168.10.1",
                        IpNumeric = CidrCalculator.IpToUInt32(IPAddress.Parse("192.168.10.1")),
                        MacAddress = "00:50:56:AA:BB:CC",
                        Vendor = "VMware, Inc.",
                        Hostname = "gateway.local",
                        ResponseTimeMs = 1.25,
                        InterfaceName = "Mock Wi-Fi",
                        FirstSeenUtc = DateTimeOffset.UtcNow,
                        LastSeenUtc = DateTimeOffset.UtcNow,
                        Status = DeviceStatus.Online,
                        Notes = "Default Gateway"
                    }
                }
            };

            var exporter = new ReportExportService();
            string csvPath = Path.Combine(tempDir, "out.csv");
            string jsonPath = Path.Combine(tempDir, "out.json");
            string htmlPath = Path.Combine(tempDir, "out.html");

            await exporter.ExportToCsvAsync(result, csvPath);
            await exporter.ExportToJsonAsync(result, jsonPath);
            await exporter.ExportToHtmlAsync(result, htmlPath, isArabic: true);

            string csv = await File.ReadAllTextAsync(csvPath);
            Assert.Contains("192.168.10.1", csv);
            Assert.Contains("\"VMware, Inc.\"", csv);

            string json = await File.ReadAllTextAsync(jsonPath);
            using JsonDocument doc = JsonDocument.Parse(json);
            Assert.Equal("H-arpscan 1.0.0", doc.RootElement.GetProperty("Generator").GetString());
            Assert.Equal(1, doc.RootElement.GetProperty("Devices").GetArrayLength());

            string html = await File.ReadAllTextAsync(htmlPath);
            Assert.Contains("dir='rtl'", html);
            Assert.Contains("192.168.10.1", html);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task OuiAndSqliteHistoryAndSettings_WorkEndToEnd()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"winarp-db-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var oui = new OuiLookupService(Path.Combine(tempDir, "oui.csv"));
            Assert.True(oui.EntryCount > 100);
            Assert.Contains("VMware", oui.LookupVendor("00:50:56:11:22:33"));
            Assert.Equal("Unknown", oui.LookupVendor("00:00:01:AA:BB:CC"));
            Assert.Contains("Randomized", oui.LookupVendor("DE:52:77:3F:28:33"));

            var repo = new SqliteHistoryRepository(Path.Combine(tempDir, "test.db"));
            var scan1 = new ScanExecutionResult
            {
                Summary = new ScanSessionSummary
                {
                    StartedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-5),
                    CompletedAtUtc = DateTimeOffset.UtcNow.AddMinutes(-4),
                    Duration = TimeSpan.FromSeconds(2),
                    AdapterId = "id1",
                    AdapterName = "Wi-Fi",
                    LocalIp = "192.168.1.5",
                    SubnetMask = "255.255.255.0",
                    GatewayIp = "192.168.1.1",
                    TargetRange = "192.168.1.0/24",
                    TotalTargetsScanned = 254,
                    DevicesFound = 2,
                    Status = ScanRunStatus.Completed
                },
                Devices = new[]
                {
                    new DiscoveredDevice { IpAddress = "192.168.1.1", IpNumeric = 3232235777, MacAddress = "00:50:56:00:00:01", Vendor = "VMware", InterfaceName = "Wi-Fi", FirstSeenUtc = DateTimeOffset.UtcNow, LastSeenUtc = DateTimeOffset.UtcNow },
                    new DiscoveredDevice { IpAddress = "192.168.1.20", IpNumeric = 3232235796, MacAddress = "B8:27:EB:11:22:33", Vendor = "Raspberry Pi", InterfaceName = "Wi-Fi", FirstSeenUtc = DateTimeOffset.UtcNow, LastSeenUtc = DateTimeOffset.UtcNow }
                }
            };
            long id1 = repo.SaveScanResult(scan1);
            Assert.True(id1 > 0);

            var scan2 = new ScanExecutionResult
            {
                Summary = new ScanSessionSummary
                {
                    StartedAtUtc = DateTimeOffset.UtcNow,
                    CompletedAtUtc = DateTimeOffset.UtcNow,
                    Duration = TimeSpan.FromSeconds(2),
                    AdapterId = "id1",
                    AdapterName = "Wi-Fi",
                    LocalIp = "192.168.1.5",
                    SubnetMask = "255.255.255.0",
                    GatewayIp = "192.168.1.1",
                    TargetRange = "192.168.1.0/24",
                    TotalTargetsScanned = 254,
                    DevicesFound = 2,
                    Status = ScanRunStatus.Completed
                },
                Devices = new[]
                {
                    new DiscoveredDevice { IpAddress = "192.168.1.1", IpNumeric = 3232235777, MacAddress = "00:50:56:00:00:01", Vendor = "VMware", InterfaceName = "Wi-Fi", FirstSeenUtc = DateTimeOffset.UtcNow, LastSeenUtc = DateTimeOffset.UtcNow },
                    new DiscoveredDevice { IpAddress = "192.168.1.30", IpNumeric = 3232235806, MacAddress = "00:0C:29:44:55:66", Vendor = "VMware", InterfaceName = "Wi-Fi", FirstSeenUtc = DateTimeOffset.UtcNow, LastSeenUtc = DateTimeOffset.UtcNow }
                }
            };
            ScanComparisonResult cmp = repo.CompareWithLatestPrevious(scan2);
            Assert.Equal(1, cmp.NewDevices.Count);
            Assert.Equal("192.168.1.30", cmp.NewDevices[0].IpAddress);
            Assert.Equal(1, cmp.DisappearedDevices.Count);
            Assert.Equal("192.168.1.20", cmp.DisappearedDevices[0].IpAddress);
            repo.SaveScanResult(scan2);
            Assert.Equal(2, repo.GetRecentSessions(10).Count);

            var settingsStore = new SettingsStore(Path.Combine(tempDir, "settings.json"));
            var s = new AppSettings { Language = "en", Theme = "Light", DefaultTimeoutMs = 950 };
            settingsStore.Save(s);
            string backupPath = Path.Combine(tempDir, "backup.json");
            await settingsStore.ExportBackupAsync(s, backupPath);
            AppSettings restored = await settingsStore.ImportBackupAsync(backupPath);
            Assert.Equal("en", restored.Language);
            Assert.Equal(950, restored.DefaultTimeoutMs);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void StrictParsingAndLimitsAndPublicOrdering_Enforced()
    {
        // Reject signed/whitespace octets and prefixes
        Assert.False(CidrCalculator.TryParseStrictIPv4("192.168.+1.1", out _));
        Assert.False(CidrCalculator.TryParseStrictIPv4("192.168. 1.1", out _));
        Assert.False(CidrCalculator.CalculateFromCidr("192.168.1.0/+24").IsSuccess);

        // Reject non-positive maxAllowedHosts (no unsigned wraparound)
        TargetCalculationResult negCidr = CidrCalculator.CalculateFromCidr("192.168.1.0/24", maxAllowedHosts: -1);
        Assert.False(negCidr.IsSuccess);
        Assert.Equal("INVALID_LIMIT", negCidr.ErrorCode);
        TargetCalculationResult zeroRange = CidrCalculator.CalculateFromRange("192.168.1.1", "192.168.1.2", maxAllowedHosts: 0);
        Assert.False(zeroRange.IsSuccess);
        Assert.Equal("INVALID_LIMIT", zeroRange.ErrorCode);

        // Public + outside subnet MUST return PUBLIC_INTERNET_BLOCKED even before confirmation
        var pubCfg = new ScanConfiguration
        {
            Adapter = CreateMockAdapter("192.168.10.5", "255.255.255.0"),
            ScopeMode = ScanScopeMode.ManualCidr,
            ManualCidr = "8.8.8.8/30",
            AllowOutOfSubnetWithConfirmation = false
        };
        TargetCalculationResult pubRes = CidrCalculator.BuildTargetsForConfiguration(pubCfg);
        Assert.False(pubRes.IsSuccess);
        Assert.Equal("PUBLIC_INTERNET_BLOCKED", pubRes.ErrorCode);
    }

    [Fact]
    public void ArpCodec_RejectsIpv6UpdateAndMalformedMacs_SupportsQinQ()
    {
        byte[] srcMac = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
        byte[] req = ArpPacketCodec.BuildArpRequestFrame(srcMac, IPAddress.Parse("192.168.10.5"), IPAddress.Parse("192.168.10.1"));
        Assert.Throws<ArgumentException>(() => ArpPacketCodec.UpdateArpRequestTargetIp(req, IPAddress.Parse("fe80::1")));

        // Strict MAC format checks
        Assert.True(ArpPacketCodec.TryParseMac("00:11:22:33:44:55", out _));
        Assert.True(ArpPacketCodec.TryParseMac("00-11-22-33-44-55", out _));
        Assert.True(ArpPacketCodec.TryParseMac("0011.2233.4455", out _));
        Assert.True(ArpPacketCodec.TryParseMac("001122334455", out _));
        Assert.False(ArpPacketCodec.TryParseMac("00:11-22.3344:55", out _));
        Assert.False(ArpPacketCodec.TryParseMac("00:11:22:33:44:55:::", out _));

        // QinQ (0x88A8 + 0x8100 + 0x0806)
        byte[] qinq = new byte[60];
        qinq[12] = 0x88; qinq[13] = 0xA8;
        qinq[16] = 0x81; qinq[17] = 0x00;
        qinq[20] = 0x08; qinq[21] = 0x06;
        qinq[22] = 0x00; qinq[23] = 0x01; // Ethernet
        qinq[24] = 0x08; qinq[25] = 0x00; // IPv4
        qinq[26] = 6; qinq[27] = 4;
        qinq[28] = 0x00; qinq[29] = 0x02; // Reply
        new byte[] { 0x00, 0x50, 0x56, 0x01, 0x02, 0x03 }.CopyTo(qinq, 30);
        IPAddress.Parse("192.168.10.1").TryWriteBytes(qinq.AsSpan(36, 4), out _);
        Assert.True(ArpPacketCodec.TryParseArpFrame(qinq, out ArpFrame? parsedQinq));
        Assert.NotNull(parsedQinq);
        Assert.Equal("192.168.10.1", parsedQinq!.SenderIp.ToString());
    }

    [Fact]
    public async Task ExportFormulaInjection_NeutralizedInCsvAndTsv_AndHtmlLocalized()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"harpscan-inj-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var result = new ScanExecutionResult
            {
                Summary = new ScanSessionSummary { Status = ScanRunStatus.Completed, DevicesFound = 1, TotalTargetsScanned = 1 },
                Devices = new[]
                {
                    new DiscoveredDevice
                    {
                        IpAddress = "192.168.1.2",
                        MacAddress = "00:11:22:33:44:55",
                        Vendor = "@SUM(1+1)",
                        Hostname = "=cmd|'/C calc'!A0",
                        Notes = "  +1+1",
                        Status = DeviceStatus.Disappeared
                    }
                }
            };

            var exporter = new ReportExportService();
            string csvPath = Path.Combine(tempDir, "nested", "out.csv");
            string htmlPath = Path.Combine(tempDir, "out.html");
            await exporter.ExportToCsvAsync(result, csvPath);
            await exporter.ExportToHtmlAsync(result, htmlPath, isArabic: true);

            string csv = await File.ReadAllTextAsync(csvPath);
            Assert.Contains("\"'@SUM(1+1)\"", csv);
            Assert.Contains("\"'=cmd|'/C calc'!A0\"", csv);
            Assert.Contains("\"'  +1+1\"", csv);

            string tsv = ReportExportService.FormatDeviceRow(result.Devices[0]);
            Assert.Contains("'=cmd|'/C calc'!A0", tsv);

            string html = await File.ReadAllTextAsync(htmlPath);
            Assert.Contains("عنوان IP", html);
            Assert.Contains("badge disappeared", html);
            Assert.Contains("applyFilter", html);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void OuiSafetyAndRfc4180_AndSettingsClamping_AndLoggerSanitization()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"harpscan-safe-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var oui = new OuiLookupService(Path.Combine(tempDir, "oui.csv"));
            // Huge prefix input must not cause StackOverflowException
            Assert.Equal("Unknown", oui.LookupVendor(new string('A', 200_000)));
            // Non-hex text must not match
            Assert.Equal(0, oui.ParseAndMergeContent("MA-L,not-hex-abcdef,Evil,Addr\n"));
            // Multi-line quoted RFC 4180 record should parse cleanly
            int added = oui.ParseAndMergeContent("MA-L,001A2B,\"Acme\nCorp\",\"Line 1\nLine 2\"\n");
            Assert.Equal(1, added);
            Assert.Equal("Acme Corp", oui.LookupVendor("00:1A:2B:00:00:01"));

            // Settings clamping
            var store = new SettingsStore(Path.Combine(tempDir, "settings.json"));
            store.Save(new AppSettings { DefaultTimeoutMs = 1, DefaultRetries = 99, DefaultPacketsPerSecond = 0, MaxAllowedHosts = -5, Language = "invalid" });
            AppSettings loaded = store.Load();
            Assert.Equal(100, loaded.DefaultTimeoutMs);
            Assert.Equal(5, loaded.DefaultRetries);
            Assert.Equal(5, loaded.DefaultPacketsPerSecond);
            Assert.Equal(1, loaded.MaxAllowedHosts);
            Assert.Equal("ar", loaded.Language);

            // Logger CR/LF sanitization
            WinArpExplorer.Core.Logging.IAppLogger logger = new WinArpExplorer.Core.Logging.FileAppLogger(Path.Combine(tempDir, "logs"));
            logger.Info("Test\nCat", "Line1\r\nForged");
            var entry = logger.GetRecentEntries(1)[0];
            Assert.False(entry.Message.Contains('\n') || entry.Message.Contains('\r'));
            Assert.Contains("\\r\\n", entry.Message);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistory_DoesNotCompareDifferentRangesOrCancelledScans()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"harpscan-db-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var repo = new SqliteHistoryRepository(Path.Combine(tempDir, "history.db"));
            var netA = new ScanExecutionResult
            {
                Summary = new ScanSessionSummary { TargetRange = "192.168.1.0/24", Status = ScanRunStatus.Completed, StartedAtUtc = DateTimeOffset.UtcNow, CompletedAtUtc = DateTimeOffset.UtcNow },
                Devices = new[] { new DiscoveredDevice { IpAddress = "192.168.1.10", IpNumeric = 1, MacAddress = "00:11:22:33:44:55" } }
            };
            repo.SaveScanResult(netA);

            var netB = new ScanExecutionResult
            {
                Summary = new ScanSessionSummary { TargetRange = "10.0.0.0/24", Status = ScanRunStatus.Completed, StartedAtUtc = DateTimeOffset.UtcNow, CompletedAtUtc = DateTimeOffset.UtcNow },
                Devices = new[] { new DiscoveredDevice { IpAddress = "10.0.0.5", IpNumeric = 2, MacAddress = "00:11:22:33:44:66" } }
            };
            ScanComparisonResult diffDiffRange = repo.CompareWithLatestPrevious(netB);
            Assert.Null(diffDiffRange.PreviousSessionId);
            Assert.Equal(0, diffDiffRange.NewDevices.Count);
            Assert.Equal(0, diffDiffRange.DisappearedDevices.Count);

            var cancelledNetA = new ScanExecutionResult
            {
                Summary = new ScanSessionSummary { TargetRange = "192.168.1.0/24", Status = ScanRunStatus.Cancelled, StartedAtUtc = DateTimeOffset.UtcNow, CompletedAtUtc = DateTimeOffset.UtcNow },
                Devices = Array.Empty<DiscoveredDevice>()
            };
            ScanComparisonResult diffCancelled = repo.CompareWithLatestPrevious(cancelledNetA);
            Assert.Null(diffCancelled.PreviousSessionId);
            Assert.Equal(0, diffCancelled.DisappearedDevices.Count);

            long idA = netA.Summary.Id;
            repo.DeleteSession(idA);
            Assert.Equal(0, repo.GetRecentSessions(10).Count);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ScanEngine_ProbeDiscoveredOnRetry_AndRejectsInvalidSenderMac()
    {
        var provider = new MockPacketCaptureProvider();
        var adapterInfo = CreateMockAdapter();
        int sentToTarget = 0;

        provider.AdapterFactory = () =>
        {
            var mock = new MockPacketCaptureAdapter(adapterInfo.NpcapDeviceName!);
            mock.OnPacketSent = (frame, m) =>
            {
                if (ArpPacketCodec.TryParseArpFrame(frame, out ArpFrame? req) && req is not null && req.TargetIp.ToString() == "192.168.10.1")
                {
                    sentToTarget++;
                    // Invalid zero MAC and multicast MAC must be ignored
                    m.EnqueueIncoming(BuildMockArpReply(new byte[] { 0, 0, 0, 0, 0, 0 }, req.TargetIp, adapterInfo.MacBytes, adapterInfo.IPv4Address!));
                    m.EnqueueIncoming(BuildMockArpReply(new byte[] { 0x01, 0x00, 0x5E, 0x01, 0x02, 0x03 }, req.TargetIp, adapterInfo.MacBytes, adapterInfo.IPv4Address!));
                    // Valid unicast reply
                    m.EnqueueIncoming(BuildMockArpReply(new byte[] { 0x00, 0x50, 0x56, 0xAA, 0xBB, 0x01 }, req.TargetIp, adapterInfo.MacBytes, adapterInfo.IPv4Address!));
                }
            };
            return mock;
        };

        var engine = new ArpScanEngine(provider, new OuiLookupService(Path.Combine(Path.GetTempPath(), $"oui-retry-{Guid.NewGuid()}.csv")));
        var cfg = new ScanConfiguration
        {
            Adapter = adapterInfo,
            ScopeMode = ScanScopeMode.SingleIp,
            ManualCidr = "192.168.10.1",
            TimeoutMs = 120,
            Retries = 2,
            PacketsPerSecond = 500,
            EnableReverseDns = false,
            ProbeDiscoveredOnRetry = true
        };

        ScanExecutionResult result = await engine.ExecuteScanAsync(cfg);
        Assert.Equal(2, sentToTarget);
        Assert.Equal(1, result.Devices.Count);
        Assert.Equal("00:50:56:AA:BB:01", result.Devices[0].MacAddress);
    }

    [Fact]
    public void NativeResolvers_CoexistWithoutTypeInitializationException()
    {
        string tempDb = Path.Combine(Path.GetTempPath(), $"resolver-check-{Guid.NewGuid()}.db");
        try
        {
            // Trigger WinSqliteNative static constructor first (same order as MainViewModel startup)
            var repo = new SqliteHistoryRepository(tempDb);
            Assert.Equal(0, repo.GetRecentSessions(5).Count);

            // Trigger NpcapNative static constructor in the same WinArpExplorer.Core assembly.
            // Previously threw TypeInitializationException wrapping InvalidOperationException
            // ("A resolver is already set for the assembly.").
            var provider = new NpcapPacketCaptureProvider();
            _ = provider.IsAvailable(out _);
        }
        finally
        {
            if (File.Exists(tempDb)) File.Delete(tempDb);
        }
    }

    [Fact]
    public async Task ScanEngine_HybridMode_CapturesActiveRepliesPassiveRequestsAndGratuitousArp()
    {
        var provider = new MockPacketCaptureProvider();
        var adapterInfo = CreateMockAdapter();

        provider.AdapterFactory = () =>
        {
            var mock = new MockPacketCaptureAdapter(adapterInfo.NpcapDeviceName!);
            mock.OnPacketSent = (frame, m) =>
            {
                if (ArpPacketCodec.TryParseArpFrame(frame, out ArpFrame? req) && req is not null && req.TargetIp.ToString() == "192.168.10.1")
                {
                    // 1) Normal active reply inside range
                    m.EnqueueIncoming(BuildMockArpReply(new byte[] { 0x00, 0x50, 0x56, 0x00, 0x00, 0x01 }, req.TargetIp, adapterInfo.MacBytes, adapterInfo.IPv4Address!));
                    // 2) Passive ARP Request from a neighbor host (.2) that was NOT actively replied to
                    m.EnqueueIncoming(ArpPacketCodec.BuildArpRequestFrame(
                        new byte[] { 0x00, 0x50, 0x56, 0x00, 0x00, 0x02 },
                        IPAddress.Parse("192.168.10.2"),
                        IPAddress.Parse("192.168.10.99")));
                    // 3) Gratuitous ARP announcement from host outside target range (.250)
                    m.EnqueueIncoming(ArpPacketCodec.BuildArpRequestFrame(
                        new byte[] { 0x00, 0x50, 0x56, 0x00, 0x00, 0xFA },
                        IPAddress.Parse("192.168.10.250"),
                        IPAddress.Parse("192.168.10.250")));
                    // 4) RFC 5227 probe with sender IP 0.0.0.0 — MUST be ignored
                    m.EnqueueIncoming(ArpPacketCodec.BuildArpRequestFrame(
                        new byte[] { 0x00, 0x50, 0x56, 0x00, 0x00, 0xFE },
                        IPAddress.Any,
                        IPAddress.Parse("192.168.10.50")));
                }
            };
            return mock;
        };

        var engine = new ArpScanEngine(provider, new OuiLookupService(Path.Combine(Path.GetTempPath(), $"oui-hyb-{Guid.NewGuid()}.csv")));
        var cfg = new ScanConfiguration
        {
            Adapter = adapterInfo,
            ScopeMode = ScanScopeMode.SingleIp,
            Mode = ScanMode.Hybrid,
            ManualCidr = "192.168.10.1",
            TimeoutMs = 150,
            Retries = 1,
            PacketsPerSecond = 500,
            PassiveListenSeconds = 0,
            CaptureOutOfRangePassiveHosts = true,
            EnableReverseDns = false
        };

        ScanExecutionResult result = await engine.ExecuteScanAsync(cfg);
        Assert.Equal(3, result.Devices.Count);
        Assert.True(result.Devices.Any(d => d.IpAddress == "192.168.10.1"));
        Assert.True(result.Devices.Any(d => d.IpAddress == "192.168.10.2"));
        Assert.True(result.Devices.Any(d => d.IpAddress == "192.168.10.250"));
        Assert.Contains("Passive (ARP Request)", result.Devices.First(d => d.IpAddress == "192.168.10.2").Notes);
        Assert.Contains("Gratuitous ARP", result.Devices.First(d => d.IpAddress == "192.168.10.250").Notes);
        Assert.Contains("Out of Range", result.Devices.First(d => d.IpAddress == "192.168.10.250").Notes);
    }

    [Fact]
    public async Task ScanEngine_PassiveOnlyMode_SendsZeroPacketsAndCapturesBroadcasts()
    {
        var provider = new MockPacketCaptureProvider();
        var adapterInfo = CreateMockAdapter();
        int packetsSent = 0;

        provider.AdapterFactory = () =>
        {
            var mock = new MockPacketCaptureAdapter(adapterInfo.NpcapDeviceName!);
            mock.OnPacketSent = (_, _) => packetsSent++;
            mock.EnqueueIncoming(ArpPacketCodec.BuildArpRequestFrame(
                new byte[] { 0xB8, 0x27, 0xEB, 0x11, 0x22, 0x33 },
                IPAddress.Parse("192.168.10.77"),
                IPAddress.Parse("192.168.10.1")));
            return mock;
        };

        var engine = new ArpScanEngine(provider, new OuiLookupService(Path.Combine(Path.GetTempPath(), $"oui-pas-{Guid.NewGuid()}.csv")));
        var cfg = new ScanConfiguration
        {
            Adapter = adapterInfo,
            ScopeMode = ScanScopeMode.AutoLocalSubnet,
            Mode = ScanMode.PassiveOnly,
            PassiveListenSeconds = 1,
            EnableReverseDns = false
        };

        ScanExecutionResult result = await engine.ExecuteScanAsync(cfg);
        Assert.Equal(0, packetsSent);
        Assert.Equal(ScanRunStatus.Completed, result.Summary.Status);
        Assert.Equal(1, result.Devices.Count);
        Assert.Equal("192.168.10.77", result.Devices[0].IpAddress);
    }

    [Fact]
    public void MacChangerService_ValidatesNormalizesAndGeneratesLaaMacs()
    {
        Assert.True(MacChangerService.TryNormalizeTargetMac("AA:BB:CC:DD:EE:FF", out byte[] bytes, out string hex12, out string formatted, out _));
        Assert.Equal("AABBCCDDEEFF", hex12);
        Assert.Equal("AA:BB:CC:DD:EE:FF", formatted);
        Assert.True(MacChangerService.IsLocallyAdministeredUnicast(bytes));

        Assert.True(MacChangerService.TryNormalizeTargetMac("00-11-22-33-44-55", out byte[] b2, out string h2, out _, out _));
        Assert.Equal("001122334455", h2);
        Assert.False(MacChangerService.IsLocallyAdministeredUnicast(b2));
        byte[] laa = MacChangerService.ToLocallyAdministeredUnicast(b2);
        Assert.True(MacChangerService.IsLocallyAdministeredUnicast(laa));
        Assert.Equal(0x02, laa[0]);

        Assert.True(MacChangerService.TryNormalizeTargetMac("001a.2b3c.4d5e", out _, out string h3, out _, out _));
        Assert.Equal("001A2B3C4D5E", h3);
        Assert.True(MacChangerService.TryNormalizeTargetMac("aabbccddeeff", out _, out string h4, out _, out _));
        Assert.Equal("AABBCCDDEEFF", h4);

        // Reject zero, broadcast, multicast, and malformed inputs
        Assert.False(MacChangerService.TryNormalizeTargetMac("00:00:00:00:00:00", out _, out _, out _, out _));
        Assert.False(MacChangerService.TryNormalizeTargetMac("FF:FF:FF:FF:FF:FF", out _, out _, out _, out _));
        Assert.False(MacChangerService.TryNormalizeTargetMac("01:00:5E:00:00:01", out _, out _, out _, out _));
        Assert.False(MacChangerService.TryNormalizeTargetMac("00:11-22:33:44:55", out _, out _, out _, out _));
        Assert.False(MacChangerService.TryNormalizeTargetMac("invalid-mac", out _, out _, out _, out _));
        Assert.False(MacChangerService.TryNormalizeTargetMac(null, out _, out _, out _, out _));

        for (int i = 0; i < 20; i++)
        {
            string randomMac = MacChangerService.GenerateRandomLocallyAdministeredMac();
            Assert.True(MacChangerService.TryNormalizeTargetMac(randomMac, out byte[] rb, out _, out _, out _));
            Assert.True(MacChangerService.IsLocallyAdministeredUnicast(rb));
        }
    }

    [Fact]
    public void MacChangerService_StartupArgsAndAdapterSelection_EnforceStrictValidation()
    {
        string guid = Guid.NewGuid().ToString("B");
        Assert.True(MacChangerService.TryBuildSafeApplyMacArgs(guid, "00:1A:2B:3C:4D:5E", out string applyArgs));
        Assert.True(MacChangerService.TryParseStartupMacAction(applyArgs.Split(' '), out string parsedGuid, out string parsedHex, out bool isRestore));
        Assert.Equal(guid.ToUpperInvariant(), parsedGuid);
        Assert.Equal("001A2B3C4D5E", parsedHex);
        Assert.False(isRestore);

        Assert.True(MacChangerService.TryBuildSafeRestoreMacArgs(guid, out string restoreArgs));
        Assert.True(MacChangerService.TryParseStartupMacAction(restoreArgs.Split(' '), out string rGuid, out _, out bool rRestore));
        Assert.Equal(guid.ToUpperInvariant(), rGuid);
        Assert.True(rRestore);

        // Reject injection payloads, invalid GUIDs, malformed lengths, and multicast MACs
        Assert.False(MacChangerService.TryBuildSafeApplyMacArgs("not-a-guid; calc.exe", "00:11:22:33:44:55", out _));
        Assert.False(MacChangerService.TryBuildSafeApplyMacArgs(guid, "01:00:5E:01:02:03", out _));
        Assert.False(MacChangerService.TryBuildSafeRestoreMacArgs("bad-guid", out _));
        Assert.False(MacChangerService.TryParseStartupMacAction(new[] { "--apply-mac", guid, "001122334455;calc" }, out _, out _, out _));
        Assert.False(MacChangerService.TryParseStartupMacAction(new[] { "--apply-mac", guid, "00:11:22:33:" }, out _, out _, out _));
        Assert.False(MacChangerService.TryParseStartupMacAction(new[] { "--apply-mac", "invalid", "001122334455" }, out _, out _, out _));
        Assert.False(MacChangerService.TryParseStartupMacAction(new[] { "--apply-mac", guid, "01005E010203" }, out _, out _, out _));
        Assert.False(MacChangerService.TryParseStartupMacAction(new[] { "--restore-mac", guid, "extra" }, out _, out _, out _));

        // Adapter selection prefers active Wi-Fi
        var eth = new NetworkAdapterInfo
        {
            Id = Guid.NewGuid().ToString("B"),
            Name = "Ethernet",
            IPv4Address = IPAddress.Parse("192.168.10.2"),
            SubnetMask = IPAddress.Parse("255.255.255.0"),
            GatewayAddress = IPAddress.Parse("192.168.10.1"),
            MacAddress = "00:11:22:33:44:02",
            ConnectionType = AdapterConnectionType.Ethernet,
            OperationalStatus = OperationalStatus.Up,
            IsSuitableForArpScan = true
        };
        var wifiDown = new NetworkAdapterInfo
        {
            Id = Guid.NewGuid().ToString("B"),
            Name = "Wi-Fi Old",
            IPv4Address = IPAddress.Parse("192.168.10.3"),
            SubnetMask = IPAddress.Parse("255.255.255.0"),
            MacAddress = "00:11:22:33:44:03",
            ConnectionType = AdapterConnectionType.WiFi,
            OperationalStatus = OperationalStatus.Down
        };
        var wifiUp = new NetworkAdapterInfo
        {
            Id = Guid.NewGuid().ToString("B"),
            Name = "Wi-Fi",
            IPv4Address = IPAddress.Parse("192.168.10.4"),
            SubnetMask = IPAddress.Parse("255.255.255.0"),
            GatewayAddress = IPAddress.Parse("192.168.10.1"),
            MacAddress = "00:11:22:33:44:04",
            ConnectionType = AdapterConnectionType.WiFi,
            OperationalStatus = OperationalStatus.Up,
            IsSuitableForArpScan = true
        };

        NetworkAdapterInfo? selected = MacChangerService.SelectTargetWiFiAdapter(new[] { eth, wifiDown, wifiUp });
        Assert.NotNull(selected);
        Assert.Equal(wifiUp.Id, selected!.Id);
    }

    [Fact]
    public void NetworkAdapterService_BuildNetworkSignature_DetectsChangesWithoutFlapping()
    {
        Assert.Equal("NONE", NetworkAdapterService.BuildNetworkSignature(null));
        Assert.False(NetworkAdapterService.HasNetworkBindingChanged(null, null));

        static NetworkAdapterInfo Make(
            string id,
            string ip,
            string mask,
            string gw,
            string mac,
            OperationalStatus status) => new()
            {
                Id = id,
                IPv4Address = IPAddress.Parse(ip),
                SubnetMask = IPAddress.Parse(mask),
                GatewayAddress = IPAddress.Parse(gw),
                MacAddress = mac,
                OperationalStatus = status
            };

        const string id = "{11111111-1111-1111-1111-111111111111}";
        NetworkAdapterInfo a = Make(id, "192.168.10.5", "255.255.255.0", "192.168.10.1", "00:11:22:33:44:55", OperationalStatus.Up);
        NetworkAdapterInfo b = Make(id, "192.168.10.5", "255.255.255.0", "192.168.10.1", "00:11:22:33:44:55", OperationalStatus.Up);
        Assert.Equal(NetworkAdapterService.BuildNetworkSignature(a), NetworkAdapterService.BuildNetworkSignature(b));
        Assert.False(NetworkAdapterService.HasNetworkBindingChanged(a, b));

        // Changing IPv4, Mask, Gateway, MAC, or OperationalStatus
        Assert.True(NetworkAdapterService.HasNetworkBindingChanged(a, Make(id, "10.0.0.5", "255.255.255.0", "192.168.10.1", "00:11:22:33:44:55", OperationalStatus.Up)));
        Assert.True(NetworkAdapterService.HasNetworkBindingChanged(a, Make(id, "192.168.10.5", "255.255.0.0", "192.168.10.1", "00:11:22:33:44:55", OperationalStatus.Up)));
        Assert.True(NetworkAdapterService.HasNetworkBindingChanged(a, Make(id, "192.168.10.5", "255.255.255.0", "192.168.10.254", "00:11:22:33:44:55", OperationalStatus.Up)));
        Assert.True(NetworkAdapterService.HasNetworkBindingChanged(a, Make(id, "192.168.10.5", "255.255.255.0", "192.168.10.1", "02:AA:BB:CC:DD:EE", OperationalStatus.Up)));
        Assert.True(NetworkAdapterService.HasNetworkBindingChanged(a, Make(id, "192.168.10.5", "255.255.255.0", "192.168.10.1", "00:11:22:33:44:55", OperationalStatus.Down)));
    }

    [Fact]
    public async Task SettingsStore_PersistsAutoRefreshAndOriginalMacBackups()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"harpscan-v22-set-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string settingsPath = Path.Combine(tempDir, "settings.json");
            string backupPath = Path.Combine(tempDir, "backup.json");
            string adapterId = Guid.NewGuid().ToString("B").ToUpperInvariant();

            var store = new SettingsStore(settingsPath);
            var settings = new AppSettings
            {
                AutoRefreshOnNetworkChange = false,
                OriginalMacBackups = new Dictionary<string, string>
                {
                    [adapterId] = "00:1A:2B:3C:4D:5E"
                }
            };

            store.Save(settings);
            AppSettings loaded = store.Load();
            Assert.False(loaded.AutoRefreshOnNetworkChange);
            Assert.True(loaded.OriginalMacBackups.TryGetValue(adapterId.ToLowerInvariant(), out string? mac));
            Assert.Equal("00:1A:2B:3C:4D:5E", mac);

            await store.ExportBackupAsync(settings, backupPath);
            AppSettings imported = await store.ImportBackupAsync(backupPath);
            Assert.False(imported.AutoRefreshOnNetworkChange);
            Assert.True(imported.OriginalMacBackups.TryGetValue(adapterId.ToLowerInvariant(), out string? importedMac));
            Assert.Equal("00:1A:2B:3C:4D:5E", importedMac);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistory_DeleteSessionsAndDeleteAllSessions_WorkTransactionally()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"harpscan-del-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var repo = new SqliteHistoryRepository(Path.Combine(tempDir, "history.db"));

            static ScanExecutionResult MakeScan(string range, string ip, string mac) => new()
            {
                Summary = new ScanSessionSummary
                {
                    TargetRange = range,
                    Status = ScanRunStatus.Completed,
                    StartedAtUtc = DateTimeOffset.UtcNow,
                    CompletedAtUtc = DateTimeOffset.UtcNow,
                    DevicesFound = 1
                },
                Devices = new[]
                {
                    new DiscoveredDevice { IpAddress = ip, IpNumeric = 1, MacAddress = mac }
                }
            };

            long id1 = repo.SaveScanResult(MakeScan("192.168.1.0/24", "192.168.1.10", "00:11:22:33:44:01"));
            long id2 = repo.SaveScanResult(MakeScan("192.168.1.0/24", "192.168.1.11", "00:11:22:33:44:02"));
            long id3 = repo.SaveScanResult(MakeScan("10.0.0.0/24", "10.0.0.10", "00:11:22:33:44:03"));
            Assert.Equal(3, repo.GetRecentSessions(10).Count);

            // Empty batch returns 0 and deletes nothing
            Assert.Equal(0, repo.DeleteSessions(Array.Empty<long>()));
            Assert.Equal(3, repo.GetRecentSessions(10).Count);

            // Duplicate IDs + non-existent ID count only actual deleted rows
            int batchDeleted = repo.DeleteSessions(new[] { id1, id1, id3, 999999 });
            Assert.Equal(2, batchDeleted);
            Assert.Equal(0, repo.GetSessionDevices(id1).Count);
            Assert.Equal(0, repo.GetSessionDevices(id3).Count);
            Assert.Equal(1, repo.GetSessionDevices(id2).Count);
            List<ScanSessionSummary> remaining = repo.GetRecentSessions(10);
            Assert.Equal(1, remaining.Count);
            Assert.Equal(id2, remaining[0].Id);

            // DeleteAllSessions clears remaining sessions and devices
            Assert.Equal(1, repo.DeleteAllSessions());
            Assert.Equal(0, repo.GetRecentSessions(10).Count);
            Assert.Equal(0, repo.GetSessionDevices(id2).Count);
            Assert.Equal(0, repo.DeleteAllSessions());
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistory_PruneOldSessions_AndCompactDatabase_ReclaimSpace()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"harpscan-vac-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string dbPath = Path.Combine(tempDir, "history.db");
            var repo = new SqliteHistoryRepository(dbPath);
            string bigNote = new string('X', 2048);

            for (int i = 0; i < 6; i++)
            {
                var devices = Enumerable.Range(1, 30)
                    .Select(j => new DiscoveredDevice
                    {
                        IpAddress = $"192.168.1.{j}",
                        IpNumeric = (uint)j,
                        MacAddress = $"00:11:22:33:{i:X2}:{j:X2}",
                        Notes = bigNote
                    })
                    .ToList();

                repo.SaveScanResult(new ScanExecutionResult
                {
                    Summary = new ScanSessionSummary
                    {
                        TargetRange = "192.168.1.0/24",
                        Status = ScanRunStatus.Completed,
                        StartedAtUtc = DateTimeOffset.UtcNow,
                        CompletedAtUtc = DateTimeOffset.UtcNow,
                        DevicesFound = devices.Count
                    },
                    Devices = devices
                });
            }

            long sizeWith6 = repo.GetDatabaseSizeBytes();
            Assert.Equal(6, repo.GetRecentSessions(20).Count);

            // Prune keeps newest 2 sessions only
            Assert.Equal(4, repo.PruneOldSessions(2));
            Assert.Equal(2, repo.GetRecentSessions(20).Count);
            Assert.Equal(0, repo.PruneOldSessions(0));

            // Compact shrinks the file dramatically after pruning
            (long before, long after) = repo.CompactDatabase();
            Assert.True(before >= sizeWith6 * 0.5);
            Assert.True(after < before);

            // DeleteAllSessions auto-compacts as well
            Assert.Equal(2, repo.DeleteAllSessions());
            Assert.True(repo.GetDatabaseSizeBytes() <= after);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ScanEngine_CapsConflictMacs_DuringArpStorm()
    {
        var provider = new MockPacketCaptureProvider();
        var adapterInfo = CreateMockAdapter();
        int totalUniqueMacs = ArpScanEngine.MaxTrackedConflictMacs + 40;

        provider.AdapterFactory = () =>
        {
            var mock = new MockPacketCaptureAdapter(adapterInfo.NpcapDeviceName!);
            mock.OnPacketSent = (frame, m) =>
            {
                if (ArpPacketCodec.TryParseArpFrame(frame, out ArpFrame? req) && req is not null && req.TargetIp.ToString() == "192.168.10.1")
                {
                    for (int i = 1; i <= totalUniqueMacs; i++)
                    {
                        byte[] spoofMac = { 0x02, 0xAA, 0xBB, 0x00, (byte)(i >> 8), (byte)(i & 0xFF) };
                        m.EnqueueIncoming(BuildMockArpReply(spoofMac, req.TargetIp, adapterInfo.MacBytes, adapterInfo.IPv4Address!));
                    }
                }
            };
            return mock;
        };

        var engine = new ArpScanEngine(provider, new OuiLookupService(Path.Combine(Path.GetTempPath(), $"oui-cap-{Guid.NewGuid()}.csv")));
        var cfg = new ScanConfiguration
        {
            Adapter = adapterInfo,
            ScopeMode = ScanScopeMode.SingleIp,
            ManualCidr = "192.168.10.1",
            TimeoutMs = 200,
            Retries = 1,
            PacketsPerSecond = 500,
            EnableReverseDns = false
        };

        ScanExecutionResult result = await engine.ExecuteScanAsync(cfg);
        Assert.Equal(1, result.Devices.Count);
        DiscoveredDevice dev = result.Devices[0];
        Assert.Equal(DeviceStatus.Conflict, dev.Status);
        Assert.Equal(ArpScanEngine.MaxTrackedConflictMacs, dev.ConflictMacs.Count);
        Assert.Contains($"truncated at {ArpScanEngine.MaxTrackedConflictMacs}", dev.Notes);
    }

    [Fact]
    public void AppDataPaths_AndSettingsStore_EnforceMigrationCapAndHistoryRetentionClamping()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"harpscan-mig-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string smallFile = Path.Combine(tempDir, "small.db");
            string bigFile = Path.Combine(tempDir, "big.db");
            File.WriteAllBytes(smallFile, new byte[1024]);
            File.WriteAllBytes(bigFile, new byte[4096]);

            Assert.True(AppDataPaths.ShouldMigrateLegacyDatabase(smallFile, maxBytes: 2048));
            Assert.False(AppDataPaths.ShouldMigrateLegacyDatabase(bigFile, maxBytes: 2048));
            Assert.False(AppDataPaths.ShouldMigrateLegacyDatabase(Path.Combine(tempDir, "missing.db"), maxBytes: 2048));

            var store = new SettingsStore(Path.Combine(tempDir, "settings.json"));
            store.Save(new AppSettings { MaxHistorySessions = 5000 });
            Assert.Equal(1000, store.Load().MaxHistorySessions);
            store.Save(new AppSettings { MaxHistorySessions = -5 });
            Assert.Equal(0, store.Load().MaxHistorySessions);
            store.Save(new AppSettings { MaxHistorySessions = 25 });
            Assert.Equal(25, store.Load().MaxHistorySessions);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task SettingsStore_NormalizesAndPersistsFavoriteMacs()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"harpscan-fav-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string settingsPath = Path.Combine(tempDir, "settings.json");
            string backupPath = Path.Combine(tempDir, "backup.json");
            var store = new SettingsStore(settingsPath);

            var settings = new AppSettings
            {
                FavoriteMacs = new List<FavoriteMacEntry>
                {
                    new() { MacAddress = "00-1a-2b-3c-4d-5e", Label = "Router\r\nMain", Vendor = "Cisco" },
                    new() { MacAddress = "00:1A:2B:3C:4D:5E", Label = "Duplicate", Vendor = "Other" },
                    new() { MacAddress = "01:00:5E:00:00:01", Label = "Multicast", Vendor = "Invalid" },
                    new() { MacAddress = "00:00:00:00:00:00", Label = "Zero", Vendor = "Invalid" },
                    new() { MacAddress = "bad-mac", Label = "Garbage", Vendor = "Invalid" },
                    new() { MacAddress = "aabb.ccdd.eeff", Label = new string('L', 120), Vendor = "Apple" }
                }
            };

            store.Save(settings);
            AppSettings loaded = store.Load();
            Assert.Equal(2, loaded.FavoriteMacs.Count);
            Assert.Equal("00:1A:2B:3C:4D:5E", loaded.FavoriteMacs[0].MacAddress);
            Assert.Equal("Router  Main", loaded.FavoriteMacs[0].Label);
            Assert.Equal("AA:BB:CC:DD:EE:FF", loaded.FavoriteMacs[1].MacAddress);
            Assert.Equal(80, loaded.FavoriteMacs[1].Label.Length);
            Assert.Contains("AA:BB:CC:DD:EE:FF", loaded.FavoriteMacs[1].DisplayText);

            await store.ExportBackupAsync(loaded, backupPath);
            AppSettings imported = await store.ImportBackupAsync(backupPath);
            Assert.Equal(2, imported.FavoriteMacs.Count);
            Assert.Equal("00:1A:2B:3C:4D:5E", imported.FavoriteMacs[0].MacAddress);
            Assert.Equal("AA:BB:CC:DD:EE:FF", imported.FavoriteMacs[1].MacAddress);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SqliteHistory_GetAllUniqueDevices_DeduplicatesPairsAndAggregatesMetadata()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"harpscan-uniq-{Guid.NewGuid()}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var repo = new SqliteHistoryRepository(Path.Combine(tempDir, "history.db"));
            DateTimeOffset t1 = new(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
            DateTimeOffset t2 = new(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);
            DateTimeOffset t3 = new(2026, 12, 3, 15, 0, 0, TimeSpan.Zero);

            repo.SaveScanResult(new ScanExecutionResult
            {
                Summary = new ScanSessionSummary { TargetRange = "192.168.1.0/24", Status = ScanRunStatus.Completed, StartedAtUtc = t1, CompletedAtUtc = t1 },
                Devices = new[]
                {
                    new DiscoveredDevice
                    {
                        IpAddress = "192.168.1.20", IpNumeric = 3232235796,
                        MacAddress = "aa:bb:cc:11:22:33", Vendor = "Unknown", Hostname = "-",
                        ResponseTimeMs = 12.5, ReplyCount = 2, FirstSeenUtc = t1, LastSeenUtc = t1
                    },
                    new DiscoveredDevice
                    {
                        IpAddress = "192.168.1.5", IpNumeric = 3232235781,
                        MacAddress = "00:11:22:33:44:55", Vendor = "Cisco", Hostname = "router.local",
                        ResponseTimeMs = 2.0, ReplyCount = 1, FirstSeenUtc = t1, LastSeenUtc = t1
                    }
                }
            });

            repo.SaveScanResult(new ScanExecutionResult
            {
                Summary = new ScanSessionSummary { TargetRange = "192.168.1.0/24", Status = ScanRunStatus.Completed, StartedAtUtc = t2, CompletedAtUtc = t2 },
                Devices = new[]
                {
                    // Duplicate (IP, MAC) with uppercase MAC, better Vendor/Hostname, earlier/later timestamps
                    new DiscoveredDevice
                    {
                        IpAddress = "192.168.1.20", IpNumeric = 3232235796,
                        MacAddress = "AA:BB:CC:11:22:33", Vendor = "Apple, Inc.", Hostname = "iphone.local",
                        ResponseTimeMs = 4.2, ReplyCount = 3, FirstSeenUtc = t2, LastSeenUtc = t2
                    },
                    // Same MAC on a different DHCP IP -> MUST remain as a separate unique row
                    new DiscoveredDevice
                    {
                        IpAddress = "192.168.1.25", IpNumeric = 3232235801,
                        MacAddress = "AA:BB:CC:11:22:33", Vendor = "Apple, Inc.", Hostname = "iphone.local",
                        ResponseTimeMs = 6.0, ReplyCount = 1, FirstSeenUtc = t2, LastSeenUtc = t2
                    },
                    // Same IP with a different MAC -> MUST remain as a separate row (with conflict flagged)
                    new DiscoveredDevice
                    {
                        IpAddress = "192.168.1.5", IpNumeric = 3232235781,
                        MacAddress = "02:DE:AD:BE:EF:01", Vendor = "Randomized", Hostname = "",
                        ResponseTimeMs = 3.0, ReplyCount = 1, FirstSeenUtc = t2, LastSeenUtc = t3,
                        Status = DeviceStatus.Conflict
                    }
                }
            });

            List<StoredDeviceSummary> unique = repo.GetAllUniqueDevices();
            Assert.Equal(4, unique.Count);

            // Ordered numerically by IP, then MAC
            Assert.Equal("192.168.1.5", unique[0].IpAddress);
            Assert.Equal("00:11:22:33:44:55", unique[0].MacAddress);
            Assert.Equal("192.168.1.5", unique[1].IpAddress);
            Assert.Equal("02:DE:AD:BE:EF:01", unique[1].MacAddress);
            Assert.True(unique[1].HadConflict);
            Assert.Equal("192.168.1.20", unique[2].IpAddress);
            Assert.Equal("192.168.1.25", unique[3].IpAddress);

            // Aggregated metadata for duplicate (192.168.1.20, AA:BB:CC:11:22:33)
            StoredDeviceSummary merged = unique[2];
            Assert.Equal("AA:BB:CC:11:22:33", merged.MacAddress);
            Assert.Equal("Apple, Inc.", merged.Vendor);
            Assert.Equal("iphone.local", merged.Hostname);
            Assert.Equal(2, merged.SessionCount);
            Assert.Equal(5, merged.TotalReplies);
            Assert.Equal(t1, merged.FirstSeenUtc);
            Assert.Equal(t2, merged.LastSeenUtc);
            Assert.Equal(4.2, merged.ResponseTimeMs);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }
}
