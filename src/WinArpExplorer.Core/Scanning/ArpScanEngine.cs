using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;
using WinArpExplorer.Core.Networking;
using WinArpExplorer.Core.Npcap;
using WinArpExplorer.Core.Oui;

namespace WinArpExplorer.Core.Scanning;

public sealed class ArpScanEngine
{
    public const int MaxTrackedConflictMacs = 64;

    private readonly IPacketCaptureProvider _captureProvider;
    private readonly OuiLookupService _ouiLookup;
    private readonly IHostnameResolver _hostnameResolver;
    private readonly IAppLogger _logger;

    private readonly object _pauseSync = new();
    private readonly SemaphoreSlim _scanGate = new(1, 1);
    private TaskCompletionSource<bool>? _resumeTcs;
    private volatile bool _isPaused;

    public ArpScanEngine(
        IPacketCaptureProvider captureProvider,
        OuiLookupService ouiLookup,
        IHostnameResolver? hostnameResolver = null,
        IAppLogger? logger = null)
    {
        _captureProvider = captureProvider;
        _ouiLookup = ouiLookup;
        _hostnameResolver = hostnameResolver ?? new ReverseDnsHostnameResolver();
        _logger = logger ?? NullAppLogger.Instance;
    }

    public bool IsPaused => _isPaused;

    public void Pause()
    {
        lock (_pauseSync)
        {
            if (_isPaused) return;
            _isPaused = true;
            _resumeTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        _logger.Info("Scanner", "Scan paused by user.");
    }

    public void Resume()
    {
        TaskCompletionSource<bool>? toComplete;
        lock (_pauseSync)
        {
            _isPaused = false;
            toComplete = _resumeTcs;
            _resumeTcs = null;
        }
        toComplete?.TrySetResult(true);
        _logger.Info("Scanner", "Scan resumed by user.");
    }

    private async Task WaitIfPausedAsync(CancellationToken ct)
    {
        TaskCompletionSource<bool>? tcs;
        lock (_pauseSync)
        {
            if (!_isPaused) return;
            tcs = _resumeTcs;
        }
        if (tcs is not null)
        {
            await tcs.Task.WaitAsync(ct).ConfigureAwait(false);
        }
    }

    public Task<ScanExecutionResult> ExecuteScanAsync(
        ScanConfiguration config,
        IProgress<ScanProgress>? progress = null,
        Action<DiscoveredDevice>? onDeviceDiscoveredOrUpdated = null,
        int largeRangeThreshold = CidrCalculator.DefaultLargeRangeWarningThreshold,
        int maxAllowedHosts = CidrCalculator.DefaultMaxAllowedHosts,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(config.Adapter);

        if (!_scanGate.Wait(0))
            throw new InvalidOperationException("A scan is already running on this ArpScanEngine instance.");

        // Run the entire scan pipeline off the caller/UI synchronization context so
        // Npcap open/close, packet sends, and loops never stall the UI thread.
        return Task.Run(async () =>
        {
            try
            {
                return await ExecuteScanCoreAsync(
                    config,
                    progress,
                    onDeviceDiscoveredOrUpdated,
                    largeRangeThreshold,
                    maxAllowedHosts,
                    cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _scanGate.Release();
            }
        }, CancellationToken.None);
    }

    private async Task<ScanExecutionResult> ExecuteScanCoreAsync(
        ScanConfiguration config,
        IProgress<ScanProgress>? progress,
        Action<DiscoveredDevice>? onDeviceDiscoveredOrUpdated,
        int largeRangeThreshold,
        int maxAllowedHosts,
        CancellationToken cancellationToken)
    {
        Resume();

        if (!config.Adapter.IsSuitableForArpScan || string.IsNullOrWhiteSpace(config.Adapter.NpcapDeviceName))
        {
            throw new NpcapAdapterException(string.IsNullOrWhiteSpace(config.Adapter.UnsuitabilityReason)
                ? $"Adapter '{config.Adapter.Name}' is not suitable for ARP scanning."
                : config.Adapter.UnsuitabilityReason);
        }

        if (config.Adapter.MacBytes.Length != 6 || config.Adapter.IPv4Address is null)
        {
            throw new NpcapAdapterException($"Adapter '{config.Adapter.Name}' lacks a valid MAC or IPv4 address.");
        }

        TargetCalculationResult calc = CidrCalculator.BuildTargetsForConfiguration(
            config, largeRangeThreshold, maxAllowedHosts);
        if (!calc.IsSuccess)
        {
            throw new InvalidOperationException(calc.ErrorMessage);
        }

        int timeoutMs = Math.Clamp(config.TimeoutMs, 100, 10000);
        int retries = Math.Clamp(config.Retries, 1, 5);
        int ratePps = Math.Clamp(config.PacketsPerSecond, 5, 2000);
        bool passiveOnly = config.Mode == ScanMode.PassiveOnly;
        bool passiveEnabled = config.Mode is ScanMode.Hybrid or ScanMode.PassiveOnly;
        int passiveListenSeconds = passiveOnly
            ? Math.Clamp(config.PassiveListenSeconds > 0 ? config.PassiveListenSeconds : 10, 1, 300)
            : Math.Clamp(config.PassiveListenSeconds, 0, 300);

        DateTimeOffset startedAt = DateTimeOffset.UtcNow;
        var scanStopwatch = Stopwatch.StartNew();

        var summary = new ScanSessionSummary
        {
            StartedAtUtc = startedAt,
            AdapterId = config.Adapter.Id,
            AdapterName = config.Adapter.Name,
            LocalIp = config.Adapter.IPv4Display,
            SubnetMask = config.Adapter.SubnetMaskDisplay,
            GatewayIp = config.Adapter.GatewayDisplay,
            TargetRange = passiveOnly ? $"{calc.NormalizedRangeDisplay} (Passive)" : calc.NormalizedRangeDisplay,
            TotalTargetsScanned = passiveOnly ? 0 : calc.Targets.Count,
            Status = ScanRunStatus.Running
        };

        var targetSet = new HashSet<uint>(calc.Targets.Select(CidrCalculator.IpToUInt32));
        uint localIpNumeric = CidrCalculator.IpToUInt32(config.Adapter.IPv4Address);
        var sentTimestamps = new ConcurrentDictionary<uint, long>();
        var discoveredMap = new ConcurrentDictionary<uint, DiscoveredDevice>();
        var deviceLock = new object();

        IPacketCaptureAdapter? adapter = null;
        Task? receiverTask = null;
        using var receiverStopCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        using var cancelReg = cancellationToken.Register(() =>
        {
            Resume();
            try { adapter?.BreakLoop(); } catch { }
        });

        int probesSent = 0;
        int totalProbes = passiveOnly ? 0 : calc.Targets.Count * retries;
        int currentRound = 0;
        string currentTargetDisplay = string.Empty;

        long minProgressIntervalTicks = (long)(Stopwatch.Frequency * 0.08); // ~12.5 Hz max UI progress rate
        long lastProgressTick = 0;

        void TryReportProgress(ScanRunStatus state, string targetText, bool force = false, double? percentOverride = null)
        {
            if (progress is null) return;
            long now = Stopwatch.GetTimestamp();
            if (!force && (now - lastProgressTick) < minProgressIntervalTicks) return;
            lastProgressTick = now;
            progress.Report(BuildProgress(
                calc.Targets.Count, probesSent, totalProbes, currentRound, retries,
                discoveredMap, state, targetText, scanStopwatch.Elapsed, percentOverride));
        }

        try
        {
            // ARP Ethernet frames are 42..60 bytes; snapLength 256 minimizes kernel buffer overhead.
            adapter = _captureProvider.OpenLive(
                config.Adapter.NpcapDeviceName,
                snapLength: 256,
                promiscuous: true,
                readTimeoutMs: 25);

            if (!adapter.IsEthernetDataLink)
            {
                throw new NpcapAdapterException($"Adapter '{config.Adapter.Name}' link layer ({adapter.DataLinkType}) is not Ethernet.");
            }

            adapter.SetBpfFilter("arp");
            _logger.Info("Scanner", $"Started ARP scan ({config.Mode}) on '{config.Adapter.Name}' ({calc.NormalizedRangeDisplay}, {calc.Targets.Count} targets, retries={retries}, rate={ratePps}pps, timeout={timeoutMs}ms, passiveSec={passiveListenSeconds}).");

            receiverTask = Task.Factory.StartNew(() =>
            {
                while (!receiverStopCts.Token.IsCancellationRequested)
                {
                    PacketReadStatus status = adapter.TryReadNextPacket(out byte[]? raw);
                    if (status == PacketReadStatus.PacketRead && raw is not null)
                    {
                        if (ArpPacketCodec.TryParseArpFrame(raw, out ArpFrame? frame) && frame is not null)
                        {
                            bool isReply = frame.Operation == ArpPacketCodec.OperationReply;
                            bool isRequest = frame.Operation == ArpPacketCodec.OperationRequest;
                            if (!isReply && !isRequest)
                                continue;

                            // ActiveOnly accepts only ARP Replies inside targetSet.
                            if (!passiveEnabled && !isReply)
                                continue;

                            uint senderIpNum = CidrCalculator.IpToUInt32(frame.SenderIp);
                            // Ignore RFC 5227 ARP probes (0.0.0.0) and our own local IP.
                            if (senderIpNum == 0 || senderIpNum == localIpNumeric)
                                continue;

                            bool inTargetRange = targetSet.Contains(senderIpNum);
                            if (!inTargetRange && (!passiveEnabled || !config.CaptureOutOfRangePassiveHosts))
                                continue;

                            if (IsInvalidSenderMac(frame.SenderMac))
                                continue;

                            bool isGratuitous = frame.SenderIp.Equals(frame.TargetIp);
                            bool wasActivelyProbed = sentTimestamps.TryGetValue(senderIpNum, out long sentTick);
                            double rttMs = 0;
                            if (isReply && wasActivelyProbed)
                            {
                                rttMs = Math.Max(0.01, (Stopwatch.GetTimestamp() - sentTick) * 1000.0 / Stopwatch.Frequency);
                            }

                            string discoverySourceTag = isReply
                                ? (wasActivelyProbed ? string.Empty : "Passive (ARP Reply)")
                                : (isGratuitous ? "Passive (Gratuitous ARP)" : "Passive (ARP Request)");

                            string senderMac = ArpPacketCodec.FormatMac(frame.SenderMac);
                            DateTimeOffset now = DateTimeOffset.UtcNow;
                            DiscoveredDevice updated;

                            lock (deviceLock)
                            {
                                if (!discoveredMap.TryGetValue(senderIpNum, out DiscoveredDevice? existing))
                                {
                                    string vendor = _ouiLookup.LookupVendor(senderMac);
                                    var notes = new List<string>(3);
                                    if (config.Adapter.GatewayAddress is not null &&
                                        frame.SenderIp.Equals(config.Adapter.GatewayAddress))
                                    {
                                        notes.Add("Default Gateway");
                                    }
                                    if (!string.IsNullOrEmpty(discoverySourceTag))
                                    {
                                        notes.Add(discoverySourceTag);
                                    }
                                    if (!inTargetRange)
                                    {
                                        notes.Add("Out of Range");
                                    }

                                    existing = new DiscoveredDevice
                                    {
                                        IpAddress = frame.SenderIp.ToString(),
                                        IpNumeric = senderIpNum,
                                        MacAddress = senderMac,
                                        Vendor = vendor,
                                        ResponseTimeMs = Math.Round(rttMs, 2),
                                        InterfaceName = config.Adapter.Name,
                                        FirstSeenUtc = now,
                                        LastSeenUtc = now,
                                        Status = DeviceStatus.Online,
                                        Notes = string.Join("; ", notes),
                                        ReplyCount = 1
                                    };
                                    discoveredMap[senderIpNum] = existing;
                                    updated = existing;
                                }
                                else
                                {
                                    existing.LastSeenUtc = now;
                                    existing.ReplyCount++;
                                    if (rttMs > 0 && (existing.ResponseTimeMs <= 0 || rttMs < existing.ResponseTimeMs))
                                    {
                                        existing.ResponseTimeMs = Math.Round(rttMs, 2);
                                    }

                                    // If a passively discovered host later responds to an active probe, note Active+Passive.
                                    if (isReply && wasActivelyProbed &&
                                        existing.Notes.Contains("Passive (", StringComparison.OrdinalIgnoreCase) &&
                                        !existing.Notes.Contains("Active+Passive", StringComparison.OrdinalIgnoreCase))
                                    {
                                        existing.Notes = existing.Notes.Replace("Passive (Gratuitous ARP)", "Active+Passive")
                                                                       .Replace("Passive (ARP Request)", "Active+Passive")
                                                                       .Replace("Passive (ARP Reply)", "Active+Passive");
                                    }

                                    if (!string.Equals(existing.MacAddress, senderMac, StringComparison.OrdinalIgnoreCase) &&
                                        !existing.ConflictMacs.Contains(senderMac, StringComparer.OrdinalIgnoreCase))
                                    {
                                        existing.Status = DeviceStatus.Conflict;
                                        if (existing.ConflictMacs.Count < MaxTrackedConflictMacs)
                                        {
                                            existing.ConflictMacs.Add(senderMac);
                                            string conflictNote = $"IP Conflict detected! Multiple MACs responded: {existing.ConflictMacsDisplay}";
                                            existing.Notes = string.IsNullOrWhiteSpace(existing.Notes)
                                                ? conflictNote
                                                : existing.Notes.Contains("IP Conflict", StringComparison.OrdinalIgnoreCase)
                                                    ? conflictNote
                                                    : $"{existing.Notes}; {conflictNote}";
                                            _logger.Warn("Scanner", $"IP conflict for {existing.IpAddress}: {existing.ConflictMacsDisplay}");
                                        }
                                        else if (!existing.Notes.Contains("truncated at", StringComparison.OrdinalIgnoreCase))
                                        {
                                            string suffix = $"; (additional MACs truncated at {MaxTrackedConflictMacs})";
                                            existing.Notes = $"{existing.Notes}{suffix}";
                                            _logger.Warn("Scanner", $"IP conflict MAC list for {existing.IpAddress} reached cap ({MaxTrackedConflictMacs}); truncating further MACs.");
                                        }
                                    }

                                    updated = existing;
                                }
                            }

                            onDeviceDiscoveredOrUpdated?.Invoke(updated);
                        }
                    }
                    else if (status == PacketReadStatus.BreakLoop)
                    {
                        break;
                    }
                    else if (status == PacketReadStatus.Error)
                    {
                        if (receiverStopCts.Token.IsCancellationRequested)
                            break;
                        Thread.Sleep(10);
                    }
                }
            }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

            if (!passiveOnly)
            {
                // Reuse a single 60-byte Ethernet+ARP frame buffer to eliminate per-packet allocations.
                byte[] frameBuffer = new byte[ArpPacketCodec.MinimumEthernetFrameLength];
                ArpPacketCodec.WriteArpRequestFrame(
                    frameBuffer,
                    config.Adapter.MacBytes,
                    config.Adapter.IPv4Address,
                    calc.Targets[0]);

                long pacingStartTick = Stopwatch.GetTimestamp();
                int actualPacketsSent = 0;

                for (int round = 1; round <= retries; round++)
                {
                    currentRound = round;
                    foreach (IPAddress targetIp in calc.Targets)
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        if (_isPaused)
                        {
                            TryReportProgress(ScanRunStatus.Paused, currentTargetDisplay, force: true);
                            await WaitIfPausedAsync(cancellationToken).ConfigureAwait(false);
                            pacingStartTick = Stopwatch.GetTimestamp();
                            actualPacketsSent = 0;
                        }

                        uint targetNum = CidrCalculator.IpToUInt32(targetIp);
                        currentTargetDisplay = targetIp.ToString();

                        if (round > 1 && !config.ProbeDiscoveredOnRetry && discoveredMap.ContainsKey(targetNum))
                        {
                            probesSent++;
                            continue;
                        }

                        double expectedElapsedMs = actualPacketsSent * 1000.0 / ratePps;
                        double actualElapsedMs = (Stopwatch.GetTimestamp() - pacingStartTick) * 1000.0 / Stopwatch.Frequency;
                        double aheadMs = expectedElapsedMs - actualElapsedMs;
                        if (aheadMs >= 16.0)
                        {
                            await Task.Delay((int)Math.Min(aheadMs, 250), cancellationToken).ConfigureAwait(false);
                        }
                        else if (aheadMs >= 1.0 && ratePps <= 60)
                        {
                            await Task.Delay((int)Math.Ceiling(aheadMs), cancellationToken).ConfigureAwait(false);
                        }

                        ArpPacketCodec.UpdateArpRequestTargetIp(frameBuffer, targetIp);
                        sentTimestamps[targetNum] = Stopwatch.GetTimestamp();
                        adapter.SendPacket(frameBuffer, frameBuffer.Length);
                        actualPacketsSent++;
                        probesSent++;

                        TryReportProgress(ScanRunStatus.Running, currentTargetDisplay);
                    }
                }

                DateTimeOffset waitDeadline = DateTimeOffset.UtcNow.AddMilliseconds(timeoutMs);
                while (DateTimeOffset.UtcNow < waitDeadline)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (_isPaused)
                    {
                        TimeSpan remainingBeforePause = waitDeadline - DateTimeOffset.UtcNow;
                        if (remainingBeforePause < TimeSpan.Zero)
                            remainingBeforePause = TimeSpan.Zero;
                        TryReportProgress(ScanRunStatus.Paused, currentTargetDisplay, force: true);
                        await WaitIfPausedAsync(cancellationToken).ConfigureAwait(false);
                        waitDeadline = DateTimeOffset.UtcNow + remainingBeforePause;
                        continue;
                    }

                    TryReportProgress(ScanRunStatus.Running, "Listening for delayed replies...");
                    int remainingMs = (int)Math.Clamp((waitDeadline - DateTimeOffset.UtcNow).TotalMilliseconds, 10, 80);
                    await Task.Delay(remainingMs, cancellationToken).ConfigureAwait(false);
                }
            }

            if (passiveEnabled && passiveListenSeconds > 0)
            {
                TimeSpan passiveTotal = TimeSpan.FromSeconds(passiveListenSeconds);
                DateTimeOffset passiveDeadline = DateTimeOffset.UtcNow + passiveTotal;
                while (DateTimeOffset.UtcNow < passiveDeadline)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    TimeSpan remaining = passiveDeadline - DateTimeOffset.UtcNow;
                    if (_isPaused)
                    {
                        if (remaining < TimeSpan.Zero)
                            remaining = TimeSpan.Zero;
                        TryReportProgress(ScanRunStatus.Paused, "Passive ARP sniffing paused", force: true);
                        await WaitIfPausedAsync(cancellationToken).ConfigureAwait(false);
                        passiveDeadline = DateTimeOffset.UtcNow + remaining;
                        continue;
                    }

                    double elapsedSec = (passiveTotal - remaining).TotalSeconds;
                    double pct = passiveOnly
                        ? Math.Clamp(elapsedSec * 100.0 / passiveTotal.TotalSeconds, 0.0, 100.0)
                        : 100.0;
                    int secsLeft = Math.Max(0, (int)Math.Ceiling(remaining.TotalSeconds));
                    string msg = passiveOnly
                        ? $"Passive ARP sniffing... ({secsLeft}s remaining)"
                        : $"Hybrid passive listen... ({secsLeft}s remaining)";
                    TryReportProgress(ScanRunStatus.Running, msg, percentOverride: pct);
                    int delayMs = (int)Math.Clamp(remaining.TotalMilliseconds, 10, 100);
                    await Task.Delay(delayMs, cancellationToken).ConfigureAwait(false);
                }
            }

            summary.Status = ScanRunStatus.Completed;
        }
        catch (OperationCanceledException)
        {
            summary.Status = ScanRunStatus.Cancelled;
            _logger.Info("Scanner", "ARP scan cancelled cleanly.");
        }
        catch (Exception ex)
        {
            summary.Status = ScanRunStatus.Failed;
            summary.ErrorMessage = ex.Message;
            _logger.Error("Scanner", $"ARP scan failed: {ex.Message}", ex);
            throw;
        }
        finally
        {
            receiverStopCts.Cancel();
            if (adapter is not null)
            {
                try { adapter.BreakLoop(); } catch { }
            }

            // Always await receiver termination before closing the native pcap handle.
            if (receiverTask is not null)
            {
                try
                {
                    await receiverTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                }
                catch { }
            }

            if (adapter is not null)
            {
                try { adapter.Dispose(); } catch { }
            }
        }

        List<DiscoveredDevice> orderedDevices = discoveredMap.Values
            .OrderBy(d => d.IpNumeric)
            .ToList();

        if (config.EnableReverseDns && orderedDevices.Count > 0 && summary.Status == ScanRunStatus.Completed)
        {
            TryReportProgress(ScanRunStatus.Running, "Resolving hostnames (Reverse DNS)...", force: true);
            using var dnsSemaphore = new SemaphoreSlim(16);
            IEnumerable<Task> dnsTasks = orderedDevices.Select(async dev =>
            {
                try
                {
                    await dnsSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                try
                {
                    if (IPAddress.TryParse(dev.IpAddress, out IPAddress? ip))
                    {
                        string host = await _hostnameResolver
                            .ResolveAsync(ip, TimeSpan.FromMilliseconds(600), cancellationToken)
                            .ConfigureAwait(false);
                        if (!string.IsNullOrWhiteSpace(host))
                        {
                            dev.Hostname = host;
                            onDeviceDiscoveredOrUpdated?.Invoke(dev);
                        }
                    }
                }
                finally
                {
                    dnsSemaphore.Release();
                }
            });

            try
            {
                await Task.WhenAll(dnsTasks).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Keep discovered ARP devices even if DNS lookup was cancelled
            }
        }

        scanStopwatch.Stop();
        summary.CompletedAtUtc = DateTimeOffset.UtcNow;
        summary.Duration = scanStopwatch.Elapsed;
        summary.DevicesFound = orderedDevices.Count;
        summary.ConflictsFound = orderedDevices.Count(d => d.HasIpConflict);

        TryReportProgress(summary.Status, string.Empty, force: true);

        _logger.Info("Scanner", $"Scan {summary.Status}: {summary.DevicesFound} devices, {summary.ConflictsFound} conflicts in {summary.Duration.TotalSeconds:0.00}s.");

        return new ScanExecutionResult
        {
            Summary = summary,
            Devices = orderedDevices
        };
    }

    private static ScanProgress BuildProgress(
        int totalTargets,
        int probesSent,
        int totalProbes,
        int currentRound,
        int totalRounds,
        ConcurrentDictionary<uint, DiscoveredDevice> discoveredMap,
        ScanRunStatus state,
        string currentTargetIp,
        TimeSpan elapsed,
        double? percentOverride = null)
    {
        double pct = percentOverride ?? (totalProbes > 0 ? Math.Min(100.0, probesSent * 100.0 / totalProbes) : 0.0);
        return new ScanProgress
        {
            TotalTargets = totalTargets,
            ProbesSent = probesSent,
            CurrentRound = currentRound,
            TotalRounds = totalRounds,
            DevicesFound = discoveredMap.Count,
            ConflictsFound = discoveredMap.Values.Count(d => d.HasIpConflict),
            PercentComplete = Math.Round(pct, 1),
            State = state,
            CurrentTargetIp = currentTargetIp,
            Elapsed = elapsed
        };
    }

    private static bool IsInvalidSenderMac(byte[] mac)
    {
        if (mac.Length != 6)
            return true;
        // Reject multicast / broadcast source MAC (I/G bit set)
        if ((mac[0] & 0x01) != 0)
            return true;
        // Reject all-zero MAC
        return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0;
    }
}
