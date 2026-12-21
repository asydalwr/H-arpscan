using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinArpExplorer.Core.Models;
using WinArpExplorer.Core.Storage;

namespace WinArpExplorer.Core.Export;

public sealed class ReportExportService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private static string AppVersion
    {
        get
        {
            Version? v = typeof(ReportExportService).Assembly.GetName().Version;
            return v is null ? "1.0.0" : $"{v.Major}.{v.Minor}.{v.Build}";
        }
    }

    public async Task ExportToCsvAsync(ScanExecutionResult result, string filePath, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(result);
        AppDataPaths.EnsureParentDirectory(filePath);

        var sb = new StringBuilder();
        sb.AppendLine("IP Address,MAC Address,Conflict MACs,Vendor,Hostname,Response Time (ms),Interface,First Seen (UTC),Last Seen (UTC),Status,Replies,Notes");

        foreach (DiscoveredDevice d in result.Devices)
        {
            sb.Append(CsvEscape(d.IpAddress)).Append(',')
              .Append(CsvEscape(d.MacAddress)).Append(',')
              .Append(CsvEscape(d.HasIpConflict ? d.ConflictMacsDisplay : "")).Append(',')
              .Append(CsvEscape(d.Vendor)).Append(',')
              .Append(CsvEscape(d.Hostname)).Append(',')
              .Append(d.ResponseTimeMs.ToString("0.##", CultureInfo.InvariantCulture)).Append(',')
              .Append(CsvEscape(d.InterfaceName)).Append(',')
              .Append(CsvEscape(d.FirstSeenUtc.ToString("O", CultureInfo.InvariantCulture))).Append(',')
              .Append(CsvEscape(d.LastSeenUtc.ToString("O", CultureInfo.InvariantCulture))).Append(',')
              .Append(CsvEscape(d.Status.ToString())).Append(',')
              .Append(d.ReplyCount.ToString(CultureInfo.InvariantCulture)).Append(',')
              .AppendLine(CsvEscape(d.Notes));
        }

        // Write UTF-8 with BOM so Microsoft Excel renders Arabic/Unicode text cleanly.
        await AppDataPaths.WriteAllTextAtomicAsync(
            filePath,
            sb.ToString(),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: true),
            ct).ConfigureAwait(false);
    }

    public async Task ExportToJsonAsync(ScanExecutionResult result, string filePath, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(result);
        AppDataPaths.EnsureParentDirectory(filePath);

        var payload = new
        {
            Generator = $"H-arpscan {AppVersion}",
            Author = "asydalwr (https://github.com/asydalwr)",
            ExportedAtUtc = DateTimeOffset.UtcNow,
            Summary = result.Summary,
            Devices = result.Devices,
            Comparison = result.ComparisonWithPrevious is null ? null : new
            {
                result.ComparisonWithPrevious.PreviousSessionId,
                result.ComparisonWithPrevious.PreviousSessionUtc,
                NewDevices = result.ComparisonWithPrevious.NewDevices.Select(d => new { d.IpAddress, d.MacAddress, d.Vendor, d.Hostname, d.Status }),
                DisappearedDevices = result.ComparisonWithPrevious.DisappearedDevices.Select(d => new { d.IpAddress, d.MacAddress, d.Vendor, d.Hostname, d.Status }),
                ChangedMacDevices = result.ComparisonWithPrevious.ChangedMacDevices.Select(x => new { x.Current.IpAddress, CurrentMac = x.Current.MacAddress, x.PreviousMac, x.Current.Vendor })
            }
        };

        string json = JsonSerializer.Serialize(payload, JsonOptions);
        await AppDataPaths.WriteAllTextAtomicAsync(filePath, json, new UTF8Encoding(false), ct).ConfigureAwait(false);
    }

    public async Task ExportToHtmlAsync(
        ScanExecutionResult result,
        string filePath,
        bool isArabic = false,
        CancellationToken ct = default,
        bool includeInteractiveControls = true)
    {
        ArgumentNullException.ThrowIfNull(result);
        AppDataPaths.EnsureParentDirectory(filePath);

        string dir = isArabic ? "rtl" : "ltr";
        string lang = isArabic ? "ar" : "en";
        string title = isArabic ? "تقرير فحص الشبكة - H-arpscan" : "H-arpscan - Network ARP Scan Report";

        var rows = new StringBuilder();
        foreach (DiscoveredDevice d in result.Devices)
        {
            string badgeClass = d.Status switch
            {
                DeviceStatus.Conflict => "badge conflict",
                DeviceStatus.New => "badge new",
                DeviceStatus.Disappeared => "badge disappeared",
                DeviceStatus.Returned => "badge returned",
                _ => "badge online"
            };
            rows.AppendLine($@"
            <tr data-status='{WebUtility.HtmlEncode(d.Status.ToString())}'>
                <td class='mono'>{WebUtility.HtmlEncode(d.IpAddress)}</td>
                <td class='mono'>{WebUtility.HtmlEncode(d.ConflictMacsDisplay)}</td>
                <td>{WebUtility.HtmlEncode(d.Vendor)}</td>
                <td>{WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(d.Hostname) ? "-" : d.Hostname)}</td>
                <td class='mono'>{d.ResponseTimeMs.ToString("0.##", CultureInfo.InvariantCulture)} ms</td>
                <td>{WebUtility.HtmlEncode(d.InterfaceName)}</td>
                <td class='mono'>{d.FirstSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)}</td>
                <td><span class='{badgeClass}'>{WebUtility.HtmlEncode(d.Status.ToString())}</span></td>
                <td>{WebUtility.HtmlEncode(d.Notes)}</td>
            </tr>");
        }

        string diffSection = string.Empty;
        if (result.ComparisonWithPrevious is { PreviousSessionId: not null } cmp)
        {
            diffSection = $@"
  <div class='card diff-bar'>
    <strong>{(isArabic ? $"مقارنة بالفحص #{cmp.PreviousSessionId}" : $"Comparison vs scan #{cmp.PreviousSessionId}")}:</strong>
    <span class='badge new'>{(isArabic ? "جديد" : "New")}: {cmp.NewDevices.Count}</span>
    <span class='badge disappeared'>{(isArabic ? "مختفٍ" : "Disappeared")}: {cmp.DisappearedDevices.Count}</span>
    <span class='badge conflict'>{(isArabic ? "تغيّر MAC" : "MAC Changed")}: {cmp.ChangedMacDevices.Count}</span>
  </div>";
        }

        string filterBar = includeInteractiveControls
            ? $@"
  <div class='toolbar no-print'>
    <input id='q' type='search' placeholder='{(isArabic ? "بحث فوري (IP، MAC، الشركة، الاسم)..." : "Filter IP, MAC, Vendor, Hostname...")}' oninput='applyFilter()' />
    <select id='st' onchange='applyFilter()'>
      <option value=''>{(isArabic ? "كل الحالات" : "All statuses")}</option>
      <option value='Online'>Online</option>
      <option value='New'>New</option>
      <option value='Conflict'>Conflict</option>
      <option value='Returned'>Returned</option>
      <option value='Disappeared'>Disappeared</option>
    </select>
  </div>"
            : string.Empty;

        string scriptBlock = includeInteractiveControls
            ? @"
<script>
function applyFilter() {
  var q = (document.getElementById('q').value || '').toLowerCase();
  var st = document.getElementById('st').value;
  var rows = document.querySelectorAll('#devices tbody tr');
  for (var i = 0; i < rows.length; i++) {
    var r = rows[i];
    var okText = !q || r.textContent.toLowerCase().indexOf(q) !== -1;
    var okSt = !st || r.getAttribute('data-status') === st;
    r.style.display = (okText && okSt) ? '' : 'none';
  }
}
</script>"
            : string.Empty;

        string html = $@"<!DOCTYPE html>
<html lang='{lang}' dir='{dir}'>
<head>
<meta charset='utf-8' />
<meta name='viewport' content='width=device-width, initial-scale=1.0' />
<title>{WebUtility.HtmlEncode(title)}</title>
<style>
  body {{ font-family: 'Segoe UI', Tahoma, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
  .container {{ max-width: 1280px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; color: #38bdf8; font-size: 24px; }}
  .meta {{ color: #94a3b8; font-size: 13px; margin-bottom: 20px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 16px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }}
  .card .label {{ color: #94a3b8; font-size: 12px; }}
  .card .value {{ font-size: 20px; font-weight: 700; margin-top: 4px; color: #f8fafc; }}
  .diff-bar {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 14px; font-size: 13px; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
  .toolbar input, .toolbar select {{ background: #1e293b; color: #e2e8f0; border: 1px solid #334155; border-radius: 8px; padding: 8px 12px; font-size: 13px; }}
  .toolbar input {{ flex: 1; min-width: 220px; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; border: 1px solid #334155; }}
  th, td {{ padding: 10px 12px; text-align: start; border-bottom: 1px solid #334155; font-size: 13px; }}
  th {{ background: #0f172a; color: #cbd5e1; font-weight: 600; }}
  tr:hover {{ background: #263348; }}
  .mono {{ font-family: Consolas, 'Cascadia Mono', monospace; direction: ltr; unicode-bidi: embed; }}
  .badge {{ padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .badge.online {{ background: #064e3b; color: #6ee7b7; }}
  .badge.new {{ background: #1e3a8a; color: #93c5fd; }}
  .badge.returned {{ background: #164e63; color: #67e8f9; }}
  .badge.disappeared {{ background: #78350f; color: #fcd34d; }}
  .badge.conflict {{ background: #7f1d1d; color: #fca5a5; }}
  @media print {{
    body {{ background: #ffffff; color: #0f172a; padding: 0; }}
    .card, table {{ background: #ffffff; border-color: #cbd5e1; }}
    th {{ background: #f1f5f9; color: #0f172a; }}
    .card .value {{ color: #0f172a; }}
    .no-print {{ display: none; }}
  }}
</style>
</head>
<body>
<div class='container'>
  <h1>{WebUtility.HtmlEncode(title)}</h1>
  <div class='meta'>{WebUtility.HtmlEncode(result.Summary.AdapterName)} | {WebUtility.HtmlEncode(result.Summary.TargetRange)} | {result.Summary.StartedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)}</div>
  <div class='cards'>
    <div class='card'><div class='label'>{(isArabic ? "الأجهزة المكتشفة" : "Devices Found")}</div><div class='value'>{result.Summary.DevicesFound}</div></div>
    <div class='card'><div class='label'>{(isArabic ? "العناوين المفحوصة" : "Targets Scanned")}</div><div class='value'>{result.Summary.TotalTargetsScanned}</div></div>
    <div class='card'><div class='label'>{(isArabic ? "التعارضات" : "Conflicts")}</div><div class='value'>{result.Summary.ConflictsFound}</div></div>
    <div class='card'><div class='label'>{(isArabic ? "المدة" : "Duration")}</div><div class='value'>{result.Summary.Duration.TotalSeconds.ToString("0.00", CultureInfo.InvariantCulture)}s</div></div>
    <div class='card'><div class='label'>{(isArabic ? "عنوان IP المحلي" : "Local IP")}</div><div class='value mono'>{WebUtility.HtmlEncode(result.Summary.LocalIp)}</div></div>
    <div class='card'><div class='label'>{(isArabic ? "البوابة الافتراضية" : "Gateway")}</div><div class='value mono'>{WebUtility.HtmlEncode(result.Summary.GatewayIp)}</div></div>
  </div>
  {diffSection}
  {filterBar}
  <table id='devices'>
    <thead>
      <tr>
        <th>{(isArabic ? "عنوان IP" : "IP Address")}</th>
        <th>{(isArabic ? "عنوان MAC" : "MAC Address")}</th>
        <th>{(isArabic ? "الشركة المصنعة" : "Vendor")}</th>
        <th>{(isArabic ? "اسم الجهاز" : "Hostname")}</th>
        <th>{(isArabic ? "زمن الاستجابة" : "RTT")}</th>
        <th>{(isArabic ? "البطاقة" : "Interface")}</th>
        <th>{(isArabic ? "أول ظهور" : "First Seen")}</th>
        <th>{(isArabic ? "الحالة" : "Status")}</th>
        <th>{(isArabic ? "ملاحظات" : "Notes")}</th>
      </tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</div>
{scriptBlock}
</body>
</html>";

        await AppDataPaths.WriteAllTextAtomicAsync(filePath, html, new UTF8Encoding(false), ct).ConfigureAwait(false);
    }

    public static string FormatDeviceRow(DiscoveredDevice d)
        => string.Join('\t',
            NeutralizeSpreadsheetFormula(d.IpAddress),
            NeutralizeSpreadsheetFormula(d.ConflictMacsDisplay),
            NeutralizeSpreadsheetFormula(d.Vendor),
            NeutralizeSpreadsheetFormula(d.Hostname),
            $"{d.ResponseTimeMs.ToString("0.##", CultureInfo.InvariantCulture)} ms",
            d.Status.ToString(),
            NeutralizeSpreadsheetFormula(d.Notes));

    public static string FormatDevicesForClipboard(IEnumerable<DiscoveredDevice> devices)
    {
        var sb = new StringBuilder();
        sb.AppendLine("IP Address\tMAC Address\tVendor\tHostname\tResponse Time\tStatus\tNotes");
        foreach (DiscoveredDevice d in devices)
            sb.AppendLine(FormatDeviceRow(d));
        return sb.ToString();
    }

    /// <summary>
    /// Neutralizes spreadsheet formula injection (CWE-1236) by prefixing dangerous leading characters with a single quote.
    /// </summary>
    public static string NeutralizeSpreadsheetFormula(string? val)
    {
        if (string.IsNullOrEmpty(val))
            return string.Empty;

        string cleaned = val.Replace("\r", " ").Replace("\n", " ");
        int firstNonSpace = 0;
        while (firstNonSpace < cleaned.Length && cleaned[firstNonSpace] is ' ' or '\t')
            firstNonSpace++;

        if (cleaned[0] is '=' or '+' or '-' or '@' or '\t' or '\r' ||
            (firstNonSpace < cleaned.Length && cleaned[firstNonSpace] is '=' or '+' or '-' or '@'))
        {
            return "'" + cleaned;
        }

        return cleaned;
    }

    private static string CsvEscape(string? val)
    {
        if (string.IsNullOrEmpty(val)) return "\"\"";
        string safe = NeutralizeSpreadsheetFormula(val);
        return $"\"{safe.Replace("\"", "\"\"")}\"";
    }
}
