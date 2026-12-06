using System.Collections.Concurrent;
using System.Reflection;
using System.Text;
using WinArpExplorer.Core.Logging;

namespace WinArpExplorer.Core.Oui;

public sealed class OuiDatabaseStats
{
    public int EntryCount { get; init; }
    public DateTimeOffset? LastUpdatedUtc { get; init; }
    public string ActiveSourcePath { get; init; } = string.Empty;
}

public sealed class OuiLookupService
{
    public const string OfficialIeeeOuiCsvUrl = "https://standards-oui.ieee.org/oui/oui.csv";
    private readonly ConcurrentDictionary<string, string> _vendors = new(StringComparer.OrdinalIgnoreCase);
    private readonly string _localOuiFilePath;
    private readonly IAppLogger _logger;
    private DateTimeOffset? _lastUpdatedUtc;

    public OuiLookupService(string? localOuiFilePath = null, IAppLogger? logger = null)
    {
        _logger = logger ?? NullAppLogger.Instance;
        _localOuiFilePath = localOuiFilePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinArpExplorer",
            "oui.csv");

        LoadInitialDatabase();
    }

    public int EntryCount => _vendors.Count;
    public DateTimeOffset? LastUpdatedUtc => _lastUpdatedUtc;
    public string LocalOuiFilePath => _localOuiFilePath;

    public OuiDatabaseStats GetStats() => new()
    {
        EntryCount = _vendors.Count,
        LastUpdatedUtc = _lastUpdatedUtc,
        ActiveSourcePath = File.Exists(_localOuiFilePath) ? _localOuiFilePath : "Embedded Seed (oui-seed.csv)"
    };

    public string LookupVendor(string? macAddress)
    {
        if (string.IsNullOrWhiteSpace(macAddress))
            return "Unknown";

        string hex = NormalizeHex(macAddress);
        if (hex.Length < 6)
            return "Unknown";

        // Check locally administered MAC bit (bit 1 of first octet): randomized MACs (e.g. modern Wi-Fi privacy MACs)
        if (TryGetFirstByte(hex, out byte firstByte) && (firstByte & 0x02) != 0)
        {
            // Still check if explicitly known (e.g. QEMU 52:54:00), otherwise report Randomized / Local MAC
            if (_vendors.TryGetValue(hex[..6], out string? knownLocal))
                return knownLocal;
            return "Unknown (Locally Administered / Randomized MAC)";
        }

        if (hex.Length >= 9 && _vendors.TryGetValue(hex[..9], out string? vendor36))
            return vendor36;

        if (hex.Length >= 7 && _vendors.TryGetValue(hex[..7], out string? vendor28))
            return vendor28;

        if (_vendors.TryGetValue(hex[..6], out string? vendor24))
            return vendor24;

        return "Unknown";
    }

    public void LoadInitialDatabase()
    {
        LoadEmbeddedSeed();

        if (File.Exists(_localOuiFilePath))
        {
            try
            {
                int imported = ParseAndMergeFile(_localOuiFilePath);
                _lastUpdatedUtc = new DateTimeOffset(File.GetLastWriteTimeUtc(_localOuiFilePath), TimeSpan.Zero);
                _logger.Info("OUI", $"Loaded {imported} OUI entries from local cache '{_localOuiFilePath}'.");
            }
            catch (Exception ex)
            {
                _logger.Warn("OUI", $"Failed loading local OUI cache '{_localOuiFilePath}'. Using embedded seed.", ex);
            }
        }
    }

    public async Task<int> ImportLocalFileAsync(string sourceFilePath, CancellationToken ct = default)
    {
        if (!File.Exists(sourceFilePath))
            throw new FileNotFoundException("Selected OUI database file was not found.", sourceFilePath);

        string content = await File.ReadAllTextAsync(sourceFilePath, ct);
        int count = ParseAndMergeContent(content);
        if (count == 0)
            throw new InvalidDataException("No valid OUI entries were found in the selected file. Supported formats: IEEE oui.csv, IEEE oui.txt, or Wireshark manuf.");

        Directory.CreateDirectory(Path.GetDirectoryName(_localOuiFilePath)!);
        await File.WriteAllTextAsync(_localOuiFilePath, content, Encoding.UTF8, ct);
        _lastUpdatedUtc = DateTimeOffset.UtcNow;
        _logger.Info("OUI", $"Imported {count} OUI entries from '{sourceFilePath}'.");
        return count;
    }

    public async Task<int> UpdateFromOfficialIeeeAsync(HttpMessageHandler? handler = null, CancellationToken ct = default)
    {
        using var client = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
        client.Timeout = TimeSpan.FromSeconds(45);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("WinArpExplorer/1.0 (+https://standards-oui.ieee.org/)");

        string csv = await client.GetStringAsync(OfficialIeeeOuiCsvUrl, ct);
        int count = ParseAndMergeContent(csv);
        if (count < 100)
            throw new InvalidDataException("Downloaded IEEE OUI CSV appears incomplete or invalid.");

        Directory.CreateDirectory(Path.GetDirectoryName(_localOuiFilePath)!);
        await File.WriteAllTextAsync(_localOuiFilePath, csv, Encoding.UTF8, ct);
        _lastUpdatedUtc = DateTimeOffset.UtcNow;
        _logger.Info("OUI", $"Updated OUI database from official IEEE CSV ({count} entries).");
        return count;
    }

    public int ParseAndMergeContent(string content)
    {
        int added = 0;
        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
                continue;

            // Format 1: IEEE CSV -> Registry,Assignment,Organization Name,Organization Address
            if (TryParseIeeeCsvLine(line, out string prefix, out string org))
            {
                _vendors[prefix] = org;
                added++;
                continue;
            }

            // Format 2: IEEE oui.txt -> "00-11-22   (hex)		Vendor Name" or "001122     (base 16)		Vendor Name"
            if (TryParseIeeeTxtLine(line, out prefix, out org))
            {
                _vendors[prefix] = org;
                added++;
                continue;
            }

            // Format 3: Wireshark manuf -> "00:11:22\tVendorShort\tVendor Full"
            if (TryParseManufLine(line, out prefix, out org))
            {
                _vendors[prefix] = org;
                added++;
            }
        }

        return added;
    }

    private int ParseAndMergeFile(string path)
    {
        string content = File.ReadAllText(path);
        return ParseAndMergeContent(content);
    }

    private void LoadEmbeddedSeed()
    {
        var asm = Assembly.GetExecutingAssembly();
        const string resourceName = "WinArpExplorer.Core.Data.oui-seed.csv";
        using Stream? stream = asm.GetManifestResourceStream(resourceName);
        if (stream is null)
            return;

        using var reader = new StreamReader(stream, Encoding.UTF8);
        string content = reader.ReadToEnd();
        ParseAndMergeContent(content);
    }

    private static bool TryParseIeeeCsvLine(string line, out string prefix, out string org)
    {
        prefix = string.Empty;
        org = string.Empty;
        if (line.StartsWith("Registry,", StringComparison.OrdinalIgnoreCase))
            return false;

        List<string> cols = SplitCsvLine(line);
        if (cols.Count < 3)
            return false;

        string assignment = NormalizeHex(cols[1]);
        string orgName = cols[2].Trim();
        if (assignment.Length is not (6 or 7 or 9) || string.IsNullOrWhiteSpace(orgName))
            return false;

        prefix = assignment;
        org = orgName;
        return true;
    }

    private static bool TryParseIeeeTxtLine(string line, out string prefix, out string org)
    {
        prefix = string.Empty;
        org = string.Empty;

        int marker = line.IndexOf("(hex)", StringComparison.OrdinalIgnoreCase);
        int markerLen = 5;
        if (marker < 0)
        {
            marker = line.IndexOf("(base 16)", StringComparison.OrdinalIgnoreCase);
            markerLen = 9;
        }
        if (marker <= 0) return false;

        string rawPrefix = NormalizeHex(line[..marker]);
        string rawOrg = line[(marker + markerLen)..].Trim();
        if (rawPrefix.Length is not (6 or 7 or 9) || string.IsNullOrWhiteSpace(rawOrg))
            return false;

        prefix = rawPrefix;
        org = rawOrg;
        return true;
    }

    private static bool TryParseManufLine(string line, out string prefix, out string org)
    {
        prefix = string.Empty;
        org = string.Empty;
        string[] parts = line.Split('\t', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return false;

        string rawPrefix = NormalizeHex(parts[0].Split('/')[0]);
        if (rawPrefix.Length != 6) return false;

        prefix = rawPrefix;
        org = (parts.Length >= 3 ? parts[2] : parts[1]).Trim();
        return !string.IsNullOrWhiteSpace(org);
    }

    private static List<string> SplitCsvLine(string line)
    {
        var result = new List<string>(4);
        var current = new StringBuilder();
        bool inQuotes = false;

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (c == ',' && !inQuotes)
            {
                result.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }
        result.Add(current.ToString());
        return result;
    }

    private static string NormalizeHex(string input)
    {
        Span<char> buf = stackalloc char[input.Length];
        int n = 0;
        foreach (char c in input)
        {
            if ((c >= '0' && c <= '9') ||
                (c >= 'a' && c <= 'f') ||
                (c >= 'A' && c <= 'F'))
            {
                buf[n++] = char.ToUpperInvariant(c);
            }
        }
        return new string(buf[..n]);
    }

    private static bool TryGetFirstByte(string hex, out byte b)
        => byte.TryParse(hex.AsSpan(0, 2), System.Globalization.NumberStyles.HexNumber, null, out b);
}
