using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinArpExplorer.Core.Models;

namespace WinArpExplorer.Core.Export;

public sealed class ReportExportService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public async Task ExportToCsvAsync(ScanExecutionResult result, string filePath, CancellationToken ct = default)
    {
        var sb = new StringBuilder();
        sb.AppendLine("IP Address,MAC Address,Conflict MACs,Vendor,Hostname,Response Time (ms),Interface,First Seen (UTC),Last Seen (UTC),Status,Replies,Notes");

        foreach (DiscoveredDevice d in result.Devices)
        {
            sb.Append(CsvEscape(d.IpAddress)).Append(',')
              .Append(CsvEscape(d.MacAddress)).Append(',')
              .Append(CsvEscape(d.HasIpConflict ? d.ConflictMacsDisplay : "")).Append(',')
              .Append(CsvEscape(d.Vendor)).Append(',')
              .Append(CsvEscape(d.Hostname)).Append(',')
              .Append(d.ResponseTimeMs.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture)).Append(',')
              .Append(CsvEscape(d.InterfaceName)).Append(',')
              .Append(CsvEscape(d.FirstSeenUtc.ToString("O"))).Append(',')
              .Append(CsvEscape(d.LastSeenUtc.ToString("O"))).Append(',')
              .Append(CsvEscape(d.Status.ToString())).Append(',')
              .Append(d.ReplyCount).Append(',')
              .AppendLine(CsvEscape(d.Notes));
        }

        // Write UTF-8 with BOM so Microsoft Excel renders Arabic/Unicode text cleanly.
        await File.WriteAllTextAsync(filePath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), ct).ConfigureAwait(false);
    }

    public async Task ExportToJsonAsync(ScanExecutionResult result, string filePath, CancellationToken ct = default)
    {
        var payload = new
        {
            Generator = "H-arpscan 1.0",
            Author = "asydalwr (https://github.com/asydalwr)",
            ExportedAtUtc = DateTimeOffset.UtcNow,
            Summary = result.Summary,
            Devices = result.Devices,
            Comparison = result.ComparisonWithPrevious is null ? null : new
            {
                result.ComparisonWithPrevious.PreviousSessionId,
                result.ComparisonWithPrevious.PreviousSessionUtc,
                NewDevices = result.ComparisonWithPrevious.NewDevices.Select(d => new { d.IpAddress, d.MacAddress, d.Vendor }),
                DisappearedDevices = result.ComparisonWithPrevious.DisappearedDevices.Select(d => new { d.IpAddress, d.MacAddress, d.Vendor }),
                ChangedMacDevices = result.ComparisonWithPrevious.ChangedMacDevices.Select(x => new { x.Current.IpAddress, CurrentMac = x.Current.MacAddress, x.PreviousMac })
            }
        };

        string json = JsonSerializer.Serialize(payload, JsonOptions);
        await File.WriteAllTextAsync(filePath, json, new UTF8Encoding(false), ct).ConfigureAwait(false);
    }

    public async Task ExportToHtmlAsync(ScanExecutionResult result, string filePath, bool isArabic = false, CancellationToken ct = default)
    {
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
                _ => "badge online"
            };
            rows.AppendLine($@"
            <tr>
                <td class='mono'>{WebUtility.HtmlEncode(d.IpAddress)}</td>
                <td class='mono'>{WebUtility.HtmlEncode(d.ConflictMacsDisplay)}</td>
                <td>{WebUtility.HtmlEncode(d.Vendor)}</td>
                <td>{WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(d.Hostname) ? "-" : d.Hostname)}</td>
                <td class='mono'>{d.ResponseTimeMs:0.##} ms</td>
                <td>{WebUtility.HtmlEncode(d.InterfaceName)}</td>
                <td class='mono'>{d.FirstSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)}</td>
                <td><span class='{badgeClass}'>{WebUtility.HtmlEncode(d.Status.ToString())}</span></td>
                <td>{WebUtility.HtmlEncode(d.Notes)}</td>
            </tr>");
        }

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
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }}
  .card .label {{ color: #94a3b8; font-size: 12px; }}
  .card .value {{ font-size: 20px; font-weight: 700; margin-top: 4px; color: #f8fafc; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; border: 1px solid #334155; }}
  th, td {{ padding: 10px 12px; text-align: start; border-bottom: 1px solid #334155; font-size: 13px; }}
  th {{ background: #0f172a; color: #cbd5e1; font-weight: 600; }}
  tr:hover {{ background: #263348; }}
  .mono {{ font-family: Consolas, 'Cascadia Mono', monospace; direction: ltr; unicode-bidi: embed; }}
  .badge {{ padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .badge.online {{ background: #064e3b; color: #6ee7b7; }}
  .badge.new {{ background: #1e3a8a; color: #93c5fd; }}
  .badge.conflict {{ background: #7f1d1d; color: #fca5a5; }}
</style>
</head>
<body>
<div class='container'>
  <h1>{WebUtility.HtmlEncode(title)}</h1>
  <div class='meta'>{WebUtility.HtmlEncode(result.Summary.AdapterName)} | {WebUtility.HtmlEncode(result.Summary.TargetRange)} | {result.Summary.StartedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)}</div>
  <div class='cards'>
    <div class='card'><div class='label'>{(isArabic ? "الأجهزة المكتشفة" : "Devices Found")}</div><div class='value'>{result.Summary.DevicesFound}</div></div>
    <div class='card'><div class='label'>{(isArabic ? "العناوين المفحوصة" : "Targets Scanned")}</div><div class='value'>{result.Summary.TotalTargetsScanned}</div></div>
    <div class='card'><div class='label'>{(isArabic ? "التعارضات" : "Conflicts")}</div><div class='value'>{result.Summary.ConflictsFound}</div></div>
    <div class='card'><div class='label'>{(isArabic ? "المدة" : "Duration")}</div><div class='value'>{result.Summary.Duration.TotalSeconds:0.00}s</div></div>
    <div class='card'><div class='label'>{(isArabic ? "عنوان IP المحلي" : "Local IP")}</div><div class='value mono'>{WebUtility.HtmlEncode(result.Summary.LocalIp)}</div></div>
    <div class='card'><div class='label'>{(isArabic ? "البوابة الافتراضية" : "Gateway")}</div><div class='value mono'>{WebUtility.HtmlEncode(result.Summary.GatewayIp)}</div></div>
  </div>
  <table>
    <thead>
      <tr>
        <th>IP Address</th>
        <th>MAC Address</th>
        <th>Vendor</th>
        <th>Hostname</th>
        <th>RTT</th>
        <th>Interface</th>
        <th>First Seen</th>
        <th>Status</th>
        <th>Notes</th>
      </tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</div>
</body>
</html>";

        await File.WriteAllTextAsync(filePath, html, new UTF8Encoding(false), ct).ConfigureAwait(false);
    }

    public static string FormatDeviceRow(DiscoveredDevice d)
        => $"{d.IpAddress}\t{d.ConflictMacsDisplay}\t{d.Vendor}\t{d.Hostname}\t{d.ResponseTimeMs:0.##} ms\t{d.Status}\t{d.Notes}";

    public static string FormatDevicesForClipboard(IEnumerable<DiscoveredDevice> devices)
    {
        var sb = new StringBuilder();
        sb.AppendLine("IP Address\tMAC Address\tVendor\tHostname\tResponse Time\tStatus\tNotes");
        foreach (DiscoveredDevice d in devices)
            sb.AppendLine(FormatDeviceRow(d));
        return sb.ToString();
    }

    private static string CsvEscape(string? val)
    {
        if (string.IsNullOrEmpty(val)) return "\"\"";
        return $"\"{val.Replace("\"", "\"\"")}\"";
    }
}
