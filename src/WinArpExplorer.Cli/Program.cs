using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinArpExplorer.Core.Export;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;
using WinArpExplorer.Core.Networking;
using WinArpExplorer.Core.Npcap;
using WinArpExplorer.Core.Oui;
using WinArpExplorer.Core.Scanning;
using WinArpExplorer.Core.Storage;

namespace WinArpExplorer.Cli;

internal static class Program
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly HashSet<string> ValueFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--interface", "-i",
        "--target", "-t",
        "--range",
        "--timeout",
        "--retries",
        "--rate",
        "--oui",
        "--csv",
        "--html",
        "--json-out",
        "--passive-seconds"
    };

    private static readonly HashSet<string> BoolFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--help", "-h",
        "--about",
        "--check-npcap",
        "--list-adapters",
        "--history",
        "--scan",
        "--json",
        "--resolve-dns",
        "--allow-out-of-subnet",
        "--strict-conflicts",
        "--hybrid",
        "--passive-only",
        "--in-range-only",
        "--no-history"
    };

    private static string AppVersion
    {
        get
        {
            Version? v = typeof(Program).Assembly.GetName().Version;
            return v is null ? "1.0.0" : $"{v.Major}.{v.Minor}.{v.Build}";
        }
    }

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0)
        {
            PrintUsage();
            return 0;
        }

        if (!TryParseArgs(args, out Dictionary<string, string> values, out HashSet<string> flags, out string? parseError))
        {
            Console.Error.WriteLine($"[ERROR] {parseError}");
            return 1;
        }

        if (flags.Contains("--help") || flags.Contains("-h"))
        {
            PrintUsage();
            return 0;
        }

        if (flags.Contains("--about"))
        {
            Console.WriteLine($"H-arpscan v{AppVersion}");
            Console.WriteLine("Developer : asydalwr");
            Console.WriteLine("GitHub    : https://github.com/asydalwr");
            Console.WriteLine("Phone     : +967776797221");
            Console.WriteLine("Instagram : riv.m4 (https://instagram.com/riv.m4)");
            Console.WriteLine("Facebook  : riv.m4 (https://facebook.com/riv.m4)");
            Console.WriteLine("Telegram  : riv_m4 (https://t.me/riv_m4)");
            return 0;
        }

        bool jsonOut = flags.Contains("--json");
        bool noHistory = flags.Contains("--no-history");
        var logger = noHistory ? (IAppLogger)NullAppLogger.Instance : new FileAppLogger();

        if (values.TryGetValue("--oui", out string? ouiQuery))
        {
            var ouiLookup = new OuiLookupService(logger: logger);
            string vendor = ouiLookup.LookupVendor(ouiQuery);
            if (jsonOut)
                Console.WriteLine(JsonSerializer.Serialize(new { Mac = ouiQuery, Vendor = vendor }, JsonOptions));
            else
                Console.WriteLine($"{ouiQuery} -> {vendor}");
            return 0;
        }

        if (flags.Contains("--check-npcap"))
        {
            var captureProvider = new NpcapPacketCaptureProvider(logger);
            var diagnostics = new NpcapDiagnosticsService(captureProvider, logger);
            NpcapStatusInfo status = diagnostics.Inspect();
            if (jsonOut)
            {
                Console.WriteLine(JsonSerializer.Serialize(status, JsonOptions));
            }
            else
            {
                Console.WriteLine($"Npcap Installed : {status.IsInstalled}");
                Console.WriteLine($"Service State   : {status.ServiceState}");
                Console.WriteLine($"Version         : {status.Version}");
                Console.WriteLine($"Libpcap         : {status.LibpcapVersionString}");
                Console.WriteLine($"AdminOnly Mode  : {status.AdminOnlyMode}");
                Console.WriteLine($"Is Administrator: {status.IsAdministrator}");
                Console.WriteLine($"Can Capture     : {status.CanCapture} ({status.DetectedNpcapDevices} devices)");
                Console.WriteLine($"Diagnostic      : [{status.DiagnosticCode}] {status.DiagnosticMessage}");
            }
            return status.CanCapture ? 0 : 2;
        }

        if (flags.Contains("--list-adapters"))
        {
            var captureProvider = new NpcapPacketCaptureProvider(logger);
            var oui = new OuiLookupService(logger: logger);
            var adapterService = new NetworkAdapterService(captureProvider, oui, logger);
            IReadOnlyList<NetworkAdapterInfo> adapters = adapterService.DiscoverAdapters(out string? warn);
            if (jsonOut)
            {
                Console.WriteLine(JsonSerializer.Serialize(new { NpcapWarning = warn, Adapters = adapters }, JsonOptions));
            }
            else
            {
                if (!string.IsNullOrWhiteSpace(warn))
                    Console.Error.WriteLine($"[WARN] {warn}");

                foreach (NetworkAdapterInfo a in adapters)
                {
                    Console.WriteLine($"[{(a.IsSuitableForArpScan ? "READY" : "UNSUITABLE")}] {a.Name} | {a.ConnectionType} | IP={a.IPv4Display} | Mask={a.SubnetMaskDisplay} | GW={a.GatewayDisplay} | MAC={a.MacAddress}");
                    Console.WriteLine($"    Desc: {a.Description} | Npcap={a.NpcapDeviceName ?? "None"}");
                    if (!a.IsSuitableForArpScan)
                        Console.WriteLine($"    Reason: {a.UnsuitabilityReason}");
                }
            }
            return 0;
        }

        if (flags.Contains("--history"))
        {
            var historyRepo = new SqliteHistoryRepository(logger: logger);
            List<ScanSessionSummary> sessions = historyRepo.GetRecentSessions(20);
            if (jsonOut)
            {
                Console.WriteLine(JsonSerializer.Serialize(sessions, JsonOptions));
            }
            else
            {
                foreach (ScanSessionSummary s in sessions)
                {
                    Console.WriteLine($"#{s.Id} | {s.StartedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)} | {s.AdapterName} | {s.TargetRange} | Found={s.DevicesFound}/{s.TotalTargetsScanned} | Conflicts={s.ConflictsFound} | {s.Status}");
                }
            }
            return 0;
        }

        if (flags.Contains("--scan"))
        {
            var captureProvider = new NpcapPacketCaptureProvider(logger);
            var diagnostics = new NpcapDiagnosticsService(captureProvider, logger);
            var oui = new OuiLookupService(logger: logger);
            var adapterService = new NetworkAdapterService(captureProvider, oui, logger);
            var exporter = new ReportExportService();
            return await RunScanAsync(values, flags, captureProvider, diagnostics, adapterService, oui, exporter, logger, jsonOut, noHistory);
        }

        Console.Error.WriteLine("No command specified. Use --help for usage.");
        return 1;
    }

    private static async Task<int> RunScanAsync(
        Dictionary<string, string> values,
        HashSet<string> flags,
        IPacketCaptureProvider captureProvider,
        NpcapDiagnosticsService diagnostics,
        NetworkAdapterService adapterService,
        OuiLookupService oui,
        ReportExportService exporter,
        IAppLogger logger,
        bool jsonOut,
        bool noHistory)
    {
        if (!TryGetBoundedInt(values, "--timeout", 1200, 100, 10000, out int timeoutMs, out string? intErr) ||
            !TryGetBoundedInt(values, "--retries", 2, 1, 5, out int retries, out intErr) ||
            !TryGetBoundedInt(values, "--rate", 250, 5, 2000, out int ratePps, out intErr) ||
            !TryGetBoundedInt(values, "--passive-seconds", 0, 0, 300, out int passiveSec, out intErr))
        {
            Console.Error.WriteLine($"[ERROR] {intErr}");
            return 1;
        }

        if (flags.Contains("--hybrid") && flags.Contains("--passive-only"))
        {
            Console.Error.WriteLine("[ERROR] --hybrid and --passive-only cannot be combined.");
            return 1;
        }

        ScanMode scanMode = flags.Contains("--passive-only")
            ? ScanMode.PassiveOnly
            : flags.Contains("--hybrid")
                ? ScanMode.Hybrid
                : ScanMode.ActiveOnly;

        NpcapStatusInfo npcap = diagnostics.Inspect();
        if (!npcap.CanCapture)
        {
            Console.Error.WriteLine($"[ERROR] [{npcap.DiagnosticCode}] {npcap.DiagnosticMessage}");
            return npcap.DiagnosticCode == "ELEVATION_REQUIRED" ? 3 : 2;
        }

        IReadOnlyList<NetworkAdapterInfo> adapters = adapterService.DiscoverAdapters(out _);
        string? ifaceArg = GetFirstValue(values, "--interface", "-i");
        NetworkAdapterInfo? selected = ifaceArg is null
            ? adapters.FirstOrDefault(a => a.IsSuitableForArpScan)
            : SelectAdapter(adapters, ifaceArg);

        if (selected is null)
        {
            Console.Error.WriteLine("[ERROR] No matching suitable network adapter found.");
            return 3;
        }

        if (!selected.IsSuitableForArpScan)
        {
            Console.Error.WriteLine($"[ERROR] Adapter '{selected.Name}' cannot be used: {selected.UnsuitabilityReason}");
            return 3;
        }

        string? targetCidr = GetFirstValue(values, "--target", "-t");
        values.TryGetValue("--range", out string? rangeArg);
        ScanScopeMode scopeMode = ScanScopeMode.AutoLocalSubnet;
        string startIp = string.Empty, endIp = string.Empty;

        if (!string.IsNullOrWhiteSpace(rangeArg))
        {
            string[] split = rangeArg.Split('-', 2);
            if (split.Length != 2)
            {
                Console.Error.WriteLine("[ERROR] --range must be formatted as <startIp>-<endIp>.");
                return 1;
            }
            scopeMode = ScanScopeMode.IpRange;
            startIp = split[0].Trim();
            endIp = split[1].Trim();
        }
        else if (!string.IsNullOrWhiteSpace(targetCidr))
        {
            scopeMode = targetCidr.Contains('/') ? ScanScopeMode.ManualCidr : ScanScopeMode.SingleIp;
        }

        var config = new ScanConfiguration
        {
            Adapter = selected,
            ScopeMode = scopeMode,
            Mode = scanMode,
            ManualCidr = targetCidr ?? string.Empty,
            RangeStartIp = startIp,
            RangeEndIp = endIp,
            TimeoutMs = timeoutMs,
            Retries = retries,
            PacketsPerSecond = ratePps,
            PassiveListenSeconds = passiveSec,
            CaptureOutOfRangePassiveHosts = !flags.Contains("--in-range-only"),
            EnableReverseDns = flags.Contains("--resolve-dns"),
            AllowOutOfSubnetWithConfirmation = flags.Contains("--allow-out-of-subnet"),
            ProbeDiscoveredOnRetry = flags.Contains("--strict-conflicts")
        };

        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler cancelHandler = (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        Console.CancelKeyPress += cancelHandler;

        var engine = new ArpScanEngine(captureProvider: captureProvider, ouiLookup: oui, logger: logger);
        try
        {
            ScanExecutionResult result = await engine.ExecuteScanAsync(config, cancellationToken: cts.Token);

            if (!noHistory)
            {
                var historyRepo = new SqliteHistoryRepository(logger: logger);
                if (result.Summary.Status == ScanRunStatus.Completed)
                    historyRepo.CompareWithLatestPrevious(result);
                historyRepo.SaveScanResult(result);
                int maxSessions = new SettingsStore(logger: logger).Load().MaxHistorySessions;
                if (maxSessions > 0)
                    historyRepo.PruneOldSessions(maxSessions);
            }

            if (values.TryGetValue("--csv", out string? csvOut) && !string.IsNullOrWhiteSpace(csvOut))
                await exporter.ExportToCsvAsync(result, csvOut);
            if (values.TryGetValue("--html", out string? htmlOut) && !string.IsNullOrWhiteSpace(htmlOut))
                await exporter.ExportToHtmlAsync(result, htmlOut);
            if (values.TryGetValue("--json-out", out string? jsonPath) && !string.IsNullOrWhiteSpace(jsonPath))
                await exporter.ExportToJsonAsync(result, jsonPath);

            if (jsonOut)
            {
                Console.WriteLine(JsonSerializer.Serialize(result, JsonOptions));
            }
            else
            {
                Console.WriteLine($"Interface : {result.Summary.AdapterName} ({result.Summary.LocalIp})");
                Console.WriteLine($"Target    : {result.Summary.TargetRange} ({result.Summary.TotalTargetsScanned} hosts)");
                Console.WriteLine($"Found     : {result.Summary.DevicesFound} devices | Conflicts: {result.Summary.ConflictsFound} | Duration: {result.Summary.Duration.TotalSeconds.ToString("0.00", CultureInfo.InvariantCulture)}s");
                Console.WriteLine(new string('-', 108));
                Console.WriteLine($"{"IP Address",-16} {"MAC Address",-24} {"RTT (ms)",-10} {"Status",-11} {"Hostname",-22} Vendor");
                Console.WriteLine(new string('-', 108));
                foreach (DiscoveredDevice d in result.Devices)
                {
                    Console.WriteLine($"{d.IpAddress,-16} {d.ConflictMacsDisplay,-24} {d.ResponseTimeMs.ToString("0.##", CultureInfo.InvariantCulture),-10} {d.Status,-11} {d.Hostname,-22} {d.Vendor}");
                }
            }

            return result.Summary.Status == ScanRunStatus.Cancelled ? 4 : 0;
        }
        catch (NpcapAccessDeniedException ex)
        {
            Console.Error.WriteLine($"[PERMISSION ERROR] {ex.Message}");
            return 3;
        }
        catch (NpcapUnavailableException ex)
        {
            Console.Error.WriteLine($"[NPCAP ERROR] {ex.Message}");
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 1;
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }
    }

    private static NetworkAdapterInfo? SelectAdapter(IReadOnlyList<NetworkAdapterInfo> adapters, string query)
    {
        return adapters.FirstOrDefault(a =>
                   a.Name.Equals(query, StringComparison.OrdinalIgnoreCase) ||
                   a.Id.Equals(query, StringComparison.OrdinalIgnoreCase) ||
                   (a.NpcapDeviceName?.Equals(query, StringComparison.OrdinalIgnoreCase) ?? false))
               ?? adapters.FirstOrDefault(a =>
                   a.NpcapDeviceName?.EndsWith(query, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    private static bool TryParseArgs(
        string[] args,
        out Dictionary<string, string> values,
        out HashSet<string> flags,
        out string? error)
    {
        values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        flags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        error = null;

        for (int i = 0; i < args.Length; i++)
        {
            string token = args[i];
            int eq = token.IndexOf('=');
            string key = eq > 0 ? token[..eq] : token;
            string? inlineValue = eq > 0 ? token[(eq + 1)..] : null;

            if (BoolFlags.Contains(key))
            {
                if (inlineValue is not null)
                {
                    error = $"Flag '{key}' does not accept a value.";
                    return false;
                }
                flags.Add(key);
                continue;
            }

            if (ValueFlags.Contains(key))
            {
                string? val = inlineValue;
                if (val is null)
                {
                    if (i + 1 >= args.Length)
                    {
                        error = $"Option '{key}' requires a value.";
                        return false;
                    }
                    val = args[++i];
                }
                values[key] = val;
                continue;
            }

            error = $"Unknown argument '{token}'. Use --help for usage.";
            return false;
        }

        return true;
    }

    private static string? GetFirstValue(Dictionary<string, string> values, params string[] keys)
    {
        foreach (string k in keys)
        {
            if (values.TryGetValue(k, out string? v))
                return v;
        }
        return null;
    }

    private static bool TryGetBoundedInt(
        Dictionary<string, string> values,
        string flag,
        int defaultValue,
        int min,
        int max,
        out int result,
        out string? error)
    {
        error = null;
        if (!values.TryGetValue(flag, out string? raw))
        {
            result = defaultValue;
            return true;
        }

        if (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed) || parsed < min || parsed > max)
        {
            result = 0;
            error = $"Invalid value '{raw}' for {flag}. Expected an integer between {min} and {max}.";
            return false;
        }

        result = parsed;
        return true;
    }

    private static void PrintUsage()
    {
        Console.WriteLine($@"H-arpscan CLI v{AppVersion} - Authorized Windows Layer-2 ARP Scanner
Developer: asydalwr | GitHub: https://github.com/asydalwr | Telegram: @riv_m4

Usage:
  h-arpscan-cli --check-npcap [--json]
  h-arpscan-cli --list-adapters [--json]
  h-arpscan-cli --oui <MAC> [--json]
  h-arpscan-cli --history [--json]
  h-arpscan-cli --about
  h-arpscan-cli --scan [options]

Scan Options:
  --interface, -i <name|guid>   Adapter name, GUID, or exact Npcap device name
  --target, -t <cidr|ip>        CIDR (e.g. 192.168.1.0/24) or single IP (defaults to local subnet)
  --range <start-end>           Explicit IPv4 range (e.g. 192.168.1.10-192.168.1.50)
  --timeout <ms>                Reply wait timeout in ms (100..10000, default 1200)
  --retries <n>                 Probe rounds (1..5, default 2)
  --rate <pps>                  Packets per second (5..2000, default 250)
  --hybrid                      Self-contained C# Hybrid mode (active probes + passive ARP sniffing)
  --passive-only                Passive-only sniffing (zero packets transmitted; captures live ARP)
  --passive-seconds <sec>       Extra listen seconds (Hybrid: 0..300) or duration (PassiveOnly: 1..300)
  --in-range-only               In Hybrid/PassiveOnly modes, ignore passive senders outside target range
  --resolve-dns                 Perform passive reverse DNS hostname lookup
  --strict-conflicts            Re-probe discovered hosts on retry rounds for conflict auditing
  --allow-out-of-subnet         Allow authorized manual CIDR outside adapter subnet
  --no-history                  Do not write scan results to SQLite history database
  --json                        Output structured JSON to stdout
  --json-out <path>             Export results to JSON file
  --csv <path>                  Export results to CSV file
  --html <path>                 Export results to HTML report");
    }
}
