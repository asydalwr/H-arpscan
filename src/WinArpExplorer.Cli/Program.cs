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

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args.Contains("--help", StringComparer.OrdinalIgnoreCase) || args.Contains("-h", StringComparer.OrdinalIgnoreCase))
        {
            PrintUsage();
            return 0;
        }

        var logger = new FileAppLogger();
        var captureProvider = new NpcapPacketCaptureProvider(logger);
        var diagnostics = new NpcapDiagnosticsService(captureProvider, logger);
        var oui = new OuiLookupService(logger: logger);
        var adapterService = new NetworkAdapterService(captureProvider, oui, logger);
        var historyRepo = new SqliteHistoryRepository(logger: logger);
        var exporter = new ReportExportService();

        bool jsonOut = args.Contains("--json", StringComparer.OrdinalIgnoreCase);

        if (args.Contains("--about", StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine("H-arpscan v1.0.0");
            Console.WriteLine("Developer : asydalwr");
            Console.WriteLine("GitHub    : https://github.com/asydalwr");
            Console.WriteLine("Phone     : +967776797221");
            Console.WriteLine("Instagram : riv.m4 (https://instagram.com/riv.m4)");
            Console.WriteLine("Facebook  : riv.m4 (https://facebook.com/riv.m4)");
            Console.WriteLine("Telegram  : riv_m4 (https://t.me/riv_m4)");
            return 0;
        }

        if (args.Contains("--check-npcap", StringComparer.OrdinalIgnoreCase))
        {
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

        if (args.Contains("--list-adapters", StringComparer.OrdinalIgnoreCase))
        {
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

        string? ouiQuery = GetArgValue(args, "--oui");
        if (ouiQuery is not null)
        {
            string vendor = oui.LookupVendor(ouiQuery);
            if (jsonOut)
                Console.WriteLine(JsonSerializer.Serialize(new { Mac = ouiQuery, Vendor = vendor }, JsonOptions));
            else
                Console.WriteLine($"{ouiQuery} -> {vendor}");
            return 0;
        }

        if (args.Contains("--history", StringComparer.OrdinalIgnoreCase))
        {
            List<ScanSessionSummary> sessions = historyRepo.GetRecentSessions(20);
            if (jsonOut)
            {
                Console.WriteLine(JsonSerializer.Serialize(sessions, JsonOptions));
            }
            else
            {
                foreach (ScanSessionSummary s in sessions)
                {
                    Console.WriteLine($"#{s.Id} | {s.StartedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)} | {s.AdapterName} | {s.TargetRange} | Found={s.DevicesFound}/{s.TotalTargetsScanned} | Conflicts={s.ConflictsFound} | {s.Status}");
                }
            }
            return 0;
        }

        if (args.Contains("--scan", StringComparer.OrdinalIgnoreCase))
        {
            return await RunScanAsync(args, diagnostics, adapterService, oui, historyRepo, exporter, logger, jsonOut);
        }

        Console.Error.WriteLine("Unknown arguments. Use --help for usage.");
        return 1;
    }

    private static async Task<int> RunScanAsync(
        string[] args,
        NpcapDiagnosticsService diagnostics,
        NetworkAdapterService adapterService,
        OuiLookupService oui,
        SqliteHistoryRepository historyRepo,
        ReportExportService exporter,
        IAppLogger logger,
        bool jsonOut)
    {
        NpcapStatusInfo npcap = diagnostics.Inspect();
        if (!npcap.CanCapture)
        {
            Console.Error.WriteLine($"[ERROR] [{npcap.DiagnosticCode}] {npcap.DiagnosticMessage}");
            return npcap.DiagnosticCode == "ELEVATION_REQUIRED" ? 3 : 2;
        }

        IReadOnlyList<NetworkAdapterInfo> adapters = adapterService.DiscoverAdapters(out _);
        string? ifaceArg = GetArgValue(args, "--interface") ?? GetArgValue(args, "-i");
        NetworkAdapterInfo? selected = ifaceArg is null
            ? adapters.FirstOrDefault(a => a.IsSuitableForArpScan)
            : adapters.FirstOrDefault(a =>
                a.Name.Equals(ifaceArg, StringComparison.OrdinalIgnoreCase) ||
                a.Id.Equals(ifaceArg, StringComparison.OrdinalIgnoreCase) ||
                (a.NpcapDeviceName?.Contains(ifaceArg, StringComparison.OrdinalIgnoreCase) ?? false));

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

        string? targetCidr = GetArgValue(args, "--target") ?? GetArgValue(args, "-t");
        string? rangeArg = GetArgValue(args, "--range");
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

        int timeoutMs = int.TryParse(GetArgValue(args, "--timeout"), out int tVal) ? tVal : 1200;
        int retries = int.TryParse(GetArgValue(args, "--retries"), out int rVal) ? rVal : 2;
        int ratePps = int.TryParse(GetArgValue(args, "--rate"), out int pVal) ? pVal : 250;
        bool resolveDns = args.Contains("--resolve-dns", StringComparer.OrdinalIgnoreCase);
        bool allowOut = args.Contains("--allow-out-of-subnet", StringComparer.OrdinalIgnoreCase);

        var config = new ScanConfiguration
        {
            Adapter = selected,
            ScopeMode = scopeMode,
            ManualCidr = targetCidr ?? string.Empty,
            RangeStartIp = startIp,
            RangeEndIp = endIp,
            TimeoutMs = timeoutMs,
            Retries = retries,
            PacketsPerSecond = ratePps,
            EnableReverseDns = resolveDns,
            AllowOutOfSubnetWithConfirmation = allowOut
        };

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        var engine = new ArpScanEngine(captureProvider: new NpcapPacketCaptureProvider(logger), ouiLookup: oui, logger: logger);
        try
        {
            ScanExecutionResult result = await engine.ExecuteScanAsync(config, cancellationToken: cts.Token);
            historyRepo.CompareWithLatestPrevious(result);
            historyRepo.SaveScanResult(result);

            string? csvOut = GetArgValue(args, "--csv");
            string? htmlOut = GetArgValue(args, "--html");
            if (!string.IsNullOrWhiteSpace(csvOut))
                await exporter.ExportToCsvAsync(result, csvOut);
            if (!string.IsNullOrWhiteSpace(htmlOut))
                await exporter.ExportToHtmlAsync(result, htmlOut);

            if (jsonOut)
            {
                Console.WriteLine(JsonSerializer.Serialize(result, JsonOptions));
            }
            else
            {
                Console.WriteLine($"Interface : {result.Summary.AdapterName} ({result.Summary.LocalIp})");
                Console.WriteLine($"Target    : {result.Summary.TargetRange} ({result.Summary.TotalTargetsScanned} hosts)");
                Console.WriteLine($"Found     : {result.Summary.DevicesFound} devices | Conflicts: {result.Summary.ConflictsFound} | Duration: {result.Summary.Duration.TotalSeconds:0.00}s");
                Console.WriteLine(new string('-', 100));
                Console.WriteLine($"{"IP Address",-16} {"MAC Address",-20} {"RTT (ms)",-10} {"Status",-10} {"Hostname",-22} Vendor");
                Console.WriteLine(new string('-', 100));
                foreach (DiscoveredDevice d in result.Devices)
                {
                    Console.WriteLine($"{d.IpAddress,-16} {d.ConflictMacsDisplay,-20} {d.ResponseTimeMs,-10:0.##} {d.Status,-10} {d.Hostname,-22} {d.Vendor}");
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
    }

    private static string? GetArgValue(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    private static void PrintUsage()
    {
        Console.WriteLine(@"H-arpscan CLI v1.0 - Authorized Windows Layer-2 ARP Scanner
Developer: asydalwr | GitHub: https://github.com/asydalwr | Telegram: @riv_m4

Usage:
  h-arpscan-cli --check-npcap [--json]
  h-arpscan-cli --list-adapters [--json]
  h-arpscan-cli --oui <MAC> [--json]
  h-arpscan-cli --history [--json]
  h-arpscan-cli --about
  h-arpscan-cli --scan [options]

Scan Options:
  --interface, -i <name|guid>   Adapter name or GUID (defaults to primary ready adapter)
  --target, -t <cidr|ip>        CIDR (e.g. 192.168.1.0/24) or single IP (defaults to local subnet)
  --range <start-end>           Explicit IPv4 range (e.g. 192.168.1.10-192.168.1.50)
  --timeout <ms>                Reply wait timeout in ms (100..10000, default 1200)
  --retries <n>                 Probe rounds (1..5, default 2)
  --rate <pps>                  Packets per second (5..2000, default 250)
  --resolve-dns                 Perform passive reverse DNS hostname lookup
  --allow-out-of-subnet         Allow authorized manual CIDR outside adapter subnet
  --json                        Output structured JSON to stdout
  --csv <path>                  Export results to CSV file
  --html <path>                 Export results to HTML report");
    }
}
