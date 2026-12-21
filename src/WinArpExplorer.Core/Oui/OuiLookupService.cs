using System.Collections.Concurrent;
using System.Reflection;
using System.Text;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Storage;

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
    public const int MaxDownloadBytes = 32 * 1024 * 1024; // 32 MB safety limit
    public const int MaxPrefixFieldLength = 64;

    private readonly ConcurrentDictionary<string, string> _vendors = new(StringComparer.OrdinalIgnoreCase);
    private readonly string _localOuiFilePath;
    private readonly IAppLogger _logger;
    private DateTimeOffset? _lastUpdatedUtc;

    public OuiLookupService(string? localOuiFilePath = null, IAppLogger? logger = null)
    {
        _logger = logger ?? NullAppLogger.Instance;
        if (localOuiFilePath is null)
        {
            AppDataPaths.EnsureMigratedFromLegacy(_logger);
            _localOuiFilePath = AppDataPaths.OuiCachePath;
        }
        else
        {
            _localOuiFilePath = localOuiFilePath;
        }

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

        if (!TryNormalizePrefixHex(macAddress, out string hex) || hex.Length < 6)
            return "Unknown";

        // Check locally administered MAC bit (bit 1 of first octet): randomized MACs (e.g. modern Wi-Fi privacy MACs)
        if (TryGetFirstByte(hex, out byte firstByte) && (firstByte & 0x02) != 0)
        {
            // Still check if explicitly known (e.g. QEMU 52:54:00), otherwise report Randomized / Local MAC
            if (TryLookupPrefix(hex, out string knownLocal))
                return knownLocal;
            return "Unknown (Locally Administered / Randomized MAC)";
        }

        if (TryLookupPrefix(hex, out string vendor))
            return vendor;

        return "Unknown";
    }

    private bool TryLookupPrefix(string hex, out string vendor)
    {
        if (hex.Length >= 9 && _vendors.TryGetValue(hex[..9], out string? v36))
        {
            vendor = v36;
            return true;
        }
        if (hex.Length >= 7 && _vendors.TryGetValue(hex[..7], out string? v28))
        {
            vendor = v28;
            return true;
        }
        if (_vendors.TryGetValue(hex[..6], out string? v24))
        {
            vendor = v24;
            return true;
        }
        vendor = string.Empty;
        return false;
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

        var fileInfo = new FileInfo(sourceFilePath);
        if (fileInfo.Length > MaxDownloadBytes)
            throw new InvalidDataException($"OUI file exceeds the maximum supported size ({MaxDownloadBytes / (1024 * 1024)} MB).");

        string content = await File.ReadAllTextAsync(sourceFilePath, ct).ConfigureAwait(false);
        int count = ParseAndMergeContent(content);
        if (count == 0)
            throw new InvalidDataException("No valid OUI entries were found in the selected file. Supported formats: IEEE oui.csv, IEEE oui.txt, or Wireshark manuf.");

        await AppDataPaths.WriteAllTextAtomicAsync(_localOuiFilePath, content, Encoding.UTF8, ct).ConfigureAwait(false);
        _lastUpdatedUtc = DateTimeOffset.UtcNow;
        _logger.Info("OUI", $"Imported {count} OUI entries from '{sourceFilePath}'.");
        return count;
    }

    public async Task<int> UpdateFromOfficialIeeeAsync(HttpMessageHandler? handler = null, CancellationToken ct = default)
    {
        using var client = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
        client.Timeout = TimeSpan.FromSeconds(45);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("H-arpscan/1.0 (+https://standards-oui.ieee.org/)");

        using HttpResponseMessage response = await client
            .GetAsync(OfficialIeeeOuiCsvUrl, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        if (response.Content.Headers.ContentLength is long contentLen && contentLen > MaxDownloadBytes)
            throw new InvalidDataException($"Remote IEEE OUI response exceeds maximum allowed size ({MaxDownloadBytes / (1024 * 1024)} MB).");

        await using Stream stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        string csv = await ReadUtf8BoundedAsync(stream, MaxDownloadBytes, ct).ConfigureAwait(false);

        int count = ParseAndMergeContent(csv);
        if (count < 100)
            throw new InvalidDataException("Downloaded IEEE OUI CSV appears incomplete or invalid.");

        await AppDataPaths.WriteAllTextAtomicAsync(_localOuiFilePath, csv, Encoding.UTF8, ct).ConfigureAwait(false);
        _lastUpdatedUtc = DateTimeOffset.UtcNow;
        _logger.Info("OUI", $"Updated OUI database from official IEEE CSV ({count} entries).");
        return count;
    }

    private static async Task<string> ReadUtf8BoundedAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        long total = 0;
        int read;
        while ((read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > maxBytes)
                throw new InvalidDataException($"Downloaded OUI file exceeded the maximum allowed size ({maxBytes / (1024 * 1024)} MB).");
            ms.Write(buffer, 0, read);
        }
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    public int ParseAndMergeContent(string content)
    {
        int added = 0;
        foreach (string record in ReadCsvAwareRecords(content))
        {
            if (string.IsNullOrWhiteSpace(record) || record.StartsWith('#'))
                continue;

            // Format 1: IEEE CSV -> Registry,Assignment,Organization Name,Organization Address
            if (TryParseIeeeCsvLine(record, out string prefix, out string org))
            {
                _vendors[prefix] = org;
                added++;
                continue;
            }

            // Format 2: IEEE oui.txt -> "00-11-22   (hex)		Vendor Name" or "001122     (base 16)		Vendor Name"
            if (TryParseIeeeTxtLine(record, out prefix, out org))
            {
                _vendors[prefix] = org;
                added++;
                continue;
            }

            // Format 3: Wireshark manuf -> "00:11:22\tVendorShort\tVendor Full"
            if (TryParseManufLine(record, out prefix, out org))
            {
                _vendors[prefix] = org;
                added++;
            }
        }

        return added;
    }

    private static IEnumerable<string> ReadCsvAwareRecords(string content)
    {
        if (string.IsNullOrEmpty(content))
            yield break;

        var current = new StringBuilder();
        bool inQuotes = false;

        for (int i = 0; i < content.Length; i++)
        {
            char c = content[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < content.Length && content[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                    continue;
                }
                inQuotes = !inQuotes;
                current.Append(c);
            }
            else if ((c == '\n' || c == '\r') && !inQuotes)
            {
                if (c == '\r' && i + 1 < content.Length && content[i + 1] == '\n')
                    i++;
                yield return current.ToString();
                current.Clear();
            }
            else
            {
                current.Append(c);
            }
        }

        if (current.Length > 0)
            yield return current.ToString();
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

        if (!TryNormalizePrefixHex(cols[1], out string assignment))
            return false;

        string orgName = cols[2].Replace('\r', ' ').Replace('\n', ' ').Trim();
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

        if (!TryNormalizePrefixHex(line[..marker], out string rawPrefix))
            return false;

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

        if (!TryNormalizePrefixHex(parts[0].Split('/')[0], out string rawPrefix))
            return false;

        if (rawPrefix.Length is not (6 or 7 or 9))
            return false;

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

    /// <summary>
    /// Strictly normalizes a MAC/OUI prefix without unbounded stackalloc (prevents StackOverflowException).
    /// Rejects strings containing non-hex characters other than standard separators (:, -, ., whitespace).
    /// </summary>
    private static bool TryNormalizePrefixHex(string input, out string hex)
    {
        hex = string.Empty;
        if (string.IsNullOrWhiteSpace(input) || input.Length > MaxPrefixFieldLength)
            return false;

        var sb = new StringBuilder(12);
        foreach (char c in input)
        {
            if ((c >= '0' && c <= '9') ||
                (c >= 'a' && c <= 'f') ||
                (c >= 'A' && c <= 'F'))
            {
                sb.Append(char.ToUpperInvariant(c));
            }
            else if (c is ':' or '-' or '.' or ' ' or '\t')
            {
                // Valid MAC/OUI separator
            }
            else
            {
                return false;
            }
        }

        if (sb.Length == 0)
            return false;

        hex = sb.ToString();
        return true;
    }

    private static bool TryGetFirstByte(string hex, out byte b)
        => byte.TryParse(hex.AsSpan(0, 2), System.Globalization.NumberStyles.HexNumber, null, out b);
}
