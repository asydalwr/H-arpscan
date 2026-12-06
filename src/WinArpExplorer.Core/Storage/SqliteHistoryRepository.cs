using System.Globalization;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;
using WinArpExplorer.Core.Networking;

namespace WinArpExplorer.Core.Storage;

public sealed class SqliteHistoryRepository
{
    private readonly string _dbPath;
    private readonly IAppLogger _logger;
    private readonly object _dbLock = new();

    public SqliteHistoryRepository(string? dbPath = null, IAppLogger? logger = null)
    {
        _logger = logger ?? NullAppLogger.Instance;
        _dbPath = dbPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinArpExplorer",
            "winarp.db");

        Directory.CreateDirectory(Path.GetDirectoryName(_dbPath)!);
        InitializeSchema();
    }

    public string DatabasePath => _dbPath;

    private void InitializeSchema()
    {
        lock (_dbLock)
        {
            using var conn = OpenConnection();
            ExecuteNonQuery(conn, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;");
            ExecuteNonQuery(conn, @"
CREATE TABLE IF NOT EXISTS scan_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at_utc TEXT NOT NULL,
    completed_at_utc TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    adapter_id TEXT NOT NULL,
    adapter_name TEXT NOT NULL,
    local_ip TEXT NOT NULL,
    subnet_mask TEXT NOT NULL,
    gateway_ip TEXT NOT NULL,
    target_range TEXT NOT NULL,
    total_targets INTEGER NOT NULL,
    devices_found INTEGER NOT NULL,
    conflicts_found INTEGER NOT NULL,
    new_devices_count INTEGER NOT NULL,
    disappeared_devices_count INTEGER NOT NULL,
    status TEXT NOT NULL,
    error_message TEXT NOT NULL
);");

            ExecuteNonQuery(conn, @"
CREATE TABLE IF NOT EXISTS scan_devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    ip_address TEXT NOT NULL,
    ip_numeric INTEGER NOT NULL,
    mac_address TEXT NOT NULL,
    conflict_macs TEXT NOT NULL,
    vendor TEXT NOT NULL,
    hostname TEXT NOT NULL,
    response_time_ms REAL NOT NULL,
    interface_name TEXT NOT NULL,
    first_seen_utc TEXT NOT NULL,
    last_seen_utc TEXT NOT NULL,
    status TEXT NOT NULL,
    notes TEXT NOT NULL,
    reply_count INTEGER NOT NULL,
    is_new INTEGER NOT NULL,
    FOREIGN KEY(session_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
);");

            ExecuteNonQuery(conn, "CREATE INDEX IF NOT EXISTS idx_scan_devices_session ON scan_devices(session_id);");
        }
    }

    public ScanComparisonResult CompareWithLatestPrevious(ScanExecutionResult current)
    {
        List<ScanSessionSummary> recent = GetRecentSessions(20);
        ScanSessionSummary? prev = recent.FirstOrDefault(s =>
            s.Id != current.Summary.Id &&
            s.Status == ScanRunStatus.Completed &&
            string.Equals(s.TargetRange, current.Summary.TargetRange, StringComparison.OrdinalIgnoreCase))
            ?? recent.FirstOrDefault(s => s.Id != current.Summary.Id && s.Status == ScanRunStatus.Completed);

        if (prev is null)
        {
            return new ScanComparisonResult
            {
                UnchangedDevices = current.Devices
            };
        }

        IReadOnlyList<DiscoveredDevice> prevDevices = GetSessionDevices(prev.Id);
        var prevByIp = prevDevices.ToDictionary(d => d.IpAddress, StringComparer.OrdinalIgnoreCase);
        var currentByIp = current.Devices.ToDictionary(d => d.IpAddress, StringComparer.OrdinalIgnoreCase);

        var newDevices = new List<DiscoveredDevice>();
        var disappeared = new List<DiscoveredDevice>();
        var changedMac = new List<(DiscoveredDevice Current, string PreviousMac)>();
        var unchanged = new List<DiscoveredDevice>();

        foreach (DiscoveredDevice cur in current.Devices)
        {
            if (!prevByIp.TryGetValue(cur.IpAddress, out DiscoveredDevice? oldDev))
            {
                cur.IsNewSincePreviousScan = true;
                if (cur.Status == DeviceStatus.Online)
                    cur.Status = DeviceStatus.New;
                newDevices.Add(cur);
            }
            else if (!string.Equals(cur.MacAddress, oldDev.MacAddress, StringComparison.OrdinalIgnoreCase))
            {
                changedMac.Add((cur, oldDev.MacAddress));
                cur.Notes = string.IsNullOrWhiteSpace(cur.Notes)
                    ? $"MAC changed from {oldDev.MacAddress}"
                    : $"{cur.Notes}; MAC changed from {oldDev.MacAddress}";
            }
            else
            {
                unchanged.Add(cur);
            }
        }

        foreach (DiscoveredDevice oldDev in prevDevices)
        {
            if (!currentByIp.ContainsKey(oldDev.IpAddress))
            {
                disappeared.Add(new DiscoveredDevice
                {
                    IpAddress = oldDev.IpAddress,
                    IpNumeric = oldDev.IpNumeric,
                    MacAddress = oldDev.MacAddress,
                    Vendor = oldDev.Vendor,
                    Hostname = oldDev.Hostname,
                    ResponseTimeMs = oldDev.ResponseTimeMs,
                    InterfaceName = oldDev.InterfaceName,
                    FirstSeenUtc = oldDev.FirstSeenUtc,
                    LastSeenUtc = oldDev.LastSeenUtc,
                    Status = DeviceStatus.Disappeared,
                    Notes = $"Last seen in scan #{prev.Id}",
                    ReplyCount = oldDev.ReplyCount
                });
            }
        }

        current.Summary.NewDevicesCount = newDevices.Count;
        current.Summary.DisappearedDevicesCount = disappeared.Count;

        var comparison = new ScanComparisonResult
        {
            PreviousSessionId = prev.Id,
            PreviousSessionUtc = prev.StartedAtUtc,
            NewDevices = newDevices,
            DisappearedDevices = disappeared,
            ChangedMacDevices = changedMac,
            UnchangedDevices = unchanged
        };
        current.ComparisonWithPrevious = comparison;
        return comparison;
    }

    public long SaveScanResult(ScanExecutionResult result)
    {
        lock (_dbLock)
        {
            using var conn = OpenConnection();
            ExecuteNonQuery(conn, "BEGIN TRANSACTION;");
            try
            {
                const string insertSessionSql = @"
INSERT INTO scan_sessions (
    started_at_utc, completed_at_utc, duration_ms, adapter_id, adapter_name,
    local_ip, subnet_mask, gateway_ip, target_range, total_targets,
    devices_found, conflicts_found, new_devices_count, disappeared_devices_count,
    status, error_message)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16);";

                IntPtr stmt = Prepare(conn, insertSessionSql);
                try
                {
                    BindText(stmt, 1, result.Summary.StartedAtUtc.ToString("O"));
                    BindText(stmt, 2, result.Summary.CompletedAtUtc.ToString("O"));
                    BindDouble(stmt, 3, result.Summary.Duration.TotalMilliseconds);
                    BindText(stmt, 4, result.Summary.AdapterId);
                    BindText(stmt, 5, result.Summary.AdapterName);
                    BindText(stmt, 6, result.Summary.LocalIp);
                    BindText(stmt, 7, result.Summary.SubnetMask);
                    BindText(stmt, 8, result.Summary.GatewayIp);
                    BindText(stmt, 9, result.Summary.TargetRange);
                    BindInt64(stmt, 10, result.Summary.TotalTargetsScanned);
                    BindInt64(stmt, 11, result.Summary.DevicesFound);
                    BindInt64(stmt, 12, result.Summary.ConflictsFound);
                    BindInt64(stmt, 13, result.Summary.NewDevicesCount);
                    BindInt64(stmt, 14, result.Summary.DisappearedDevicesCount);
                    BindText(stmt, 15, result.Summary.Status.ToString());
                    BindText(stmt, 16, result.Summary.ErrorMessage ?? string.Empty);

                    int rc = WinSqliteNative.sqlite3_step(stmt);
                    if (rc != WinSqliteNative.SQLITE_DONE)
                        throw new InvalidOperationException($"Failed inserting scan session: {WinSqliteNative.GetErrorMessage(conn.Handle)}");
                }
                finally
                {
                    WinSqliteNative.sqlite3_finalize(stmt);
                }

                long sessionId = WinSqliteNative.sqlite3_last_insert_rowid(conn.Handle);
                result.Summary.Id = sessionId;

                const string insertDeviceSql = @"
INSERT INTO scan_devices (
    session_id, ip_address, ip_numeric, mac_address, conflict_macs,
    vendor, hostname, response_time_ms, interface_name, first_seen_utc,
    last_seen_utc, status, notes, reply_count, is_new)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15);";

                foreach (DiscoveredDevice d in result.Devices)
                {
                    IntPtr dStmt = Prepare(conn, insertDeviceSql);
                    try
                    {
                        BindInt64(dStmt, 1, sessionId);
                        BindText(dStmt, 2, d.IpAddress);
                        BindInt64(dStmt, 3, d.IpNumeric);
                        BindText(dStmt, 4, d.MacAddress);
                        BindText(dStmt, 5, string.Join(";", d.ConflictMacs));
                        BindText(dStmt, 6, d.Vendor);
                        BindText(dStmt, 7, d.Hostname);
                        BindDouble(dStmt, 8, d.ResponseTimeMs);
                        BindText(dStmt, 9, d.InterfaceName);
                        BindText(dStmt, 10, d.FirstSeenUtc.ToString("O"));
                        BindText(dStmt, 11, d.LastSeenUtc.ToString("O"));
                        BindText(dStmt, 12, d.Status.ToString());
                        BindText(dStmt, 13, d.Notes);
                        BindInt64(dStmt, 14, d.ReplyCount);
                        BindInt64(dStmt, 15, d.IsNewSincePreviousScan ? 1 : 0);

                        int rc = WinSqliteNative.sqlite3_step(dStmt);
                        if (rc != WinSqliteNative.SQLITE_DONE)
                            throw new InvalidOperationException($"Failed inserting device '{d.IpAddress}': {WinSqliteNative.GetErrorMessage(conn.Handle)}");
                    }
                    finally
                    {
                        WinSqliteNative.sqlite3_finalize(dStmt);
                    }
                }

                ExecuteNonQuery(conn, "COMMIT;");
                return sessionId;
            }
            catch
            {
                try { ExecuteNonQuery(conn, "ROLLBACK;"); } catch { }
                throw;
            }
        }
    }

    public List<ScanSessionSummary> GetRecentSessions(int limit = 50)
    {
        lock (_dbLock)
        {
            using var conn = OpenConnection();
            const string sql = @"
SELECT id, started_at_utc, completed_at_utc, duration_ms, adapter_id, adapter_name,
       local_ip, subnet_mask, gateway_ip, target_range, total_targets,
       devices_found, conflicts_found, new_devices_count, disappeared_devices_count,
       status, error_message
FROM scan_sessions
ORDER BY id DESC
LIMIT ?1;";

            var list = new List<ScanSessionSummary>();
            IntPtr stmt = Prepare(conn, sql);
            try
            {
                BindInt64(stmt, 1, limit);
                while (WinSqliteNative.sqlite3_step(stmt) == WinSqliteNative.SQLITE_ROW)
                {
                    Enum.TryParse(WinSqliteNative.GetColumnText(stmt, 15), out ScanRunStatus status);
                    list.Add(new ScanSessionSummary
                    {
                        Id = WinSqliteNative.sqlite3_column_int64(stmt, 0),
                        StartedAtUtc = DateTimeOffset.Parse(WinSqliteNative.GetColumnText(stmt, 1), CultureInfo.InvariantCulture),
                        CompletedAtUtc = DateTimeOffset.Parse(WinSqliteNative.GetColumnText(stmt, 2), CultureInfo.InvariantCulture),
                        Duration = TimeSpan.FromMilliseconds(WinSqliteNative.sqlite3_column_double(stmt, 3)),
                        AdapterId = WinSqliteNative.GetColumnText(stmt, 4),
                        AdapterName = WinSqliteNative.GetColumnText(stmt, 5),
                        LocalIp = WinSqliteNative.GetColumnText(stmt, 6),
                        SubnetMask = WinSqliteNative.GetColumnText(stmt, 7),
                        GatewayIp = WinSqliteNative.GetColumnText(stmt, 8),
                        TargetRange = WinSqliteNative.GetColumnText(stmt, 9),
                        TotalTargetsScanned = (int)WinSqliteNative.sqlite3_column_int64(stmt, 10),
                        DevicesFound = (int)WinSqliteNative.sqlite3_column_int64(stmt, 11),
                        ConflictsFound = (int)WinSqliteNative.sqlite3_column_int64(stmt, 12),
                        NewDevicesCount = (int)WinSqliteNative.sqlite3_column_int64(stmt, 13),
                        DisappearedDevicesCount = (int)WinSqliteNative.sqlite3_column_int64(stmt, 14),
                        Status = status,
                        ErrorMessage = WinSqliteNative.GetColumnText(stmt, 16)
                    });
                }
            }
            finally
            {
                WinSqliteNative.sqlite3_finalize(stmt);
            }

            return list;
        }
    }

    public List<DiscoveredDevice> GetSessionDevices(long sessionId)
    {
        lock (_dbLock)
        {
            using var conn = OpenConnection();
            const string sql = @"
SELECT ip_address, ip_numeric, mac_address, conflict_macs, vendor, hostname,
       response_time_ms, interface_name, first_seen_utc, last_seen_utc,
       status, notes, reply_count, is_new
FROM scan_devices
WHERE session_id = ?1
ORDER BY ip_numeric ASC;";

            var list = new List<DiscoveredDevice>();
            IntPtr stmt = Prepare(conn, sql);
            try
            {
                BindInt64(stmt, 1, sessionId);
                while (WinSqliteNative.sqlite3_step(stmt) == WinSqliteNative.SQLITE_ROW)
                {
                    Enum.TryParse(WinSqliteNative.GetColumnText(stmt, 10), out DeviceStatus status);
                    var device = new DiscoveredDevice
                    {
                        IpAddress = WinSqliteNative.GetColumnText(stmt, 0),
                        IpNumeric = (uint)WinSqliteNative.sqlite3_column_int64(stmt, 1),
                        MacAddress = WinSqliteNative.GetColumnText(stmt, 2),
                        Vendor = WinSqliteNative.GetColumnText(stmt, 4),
                        Hostname = WinSqliteNative.GetColumnText(stmt, 5),
                        ResponseTimeMs = WinSqliteNative.sqlite3_column_double(stmt, 6),
                        InterfaceName = WinSqliteNative.GetColumnText(stmt, 7),
                        FirstSeenUtc = DateTimeOffset.Parse(WinSqliteNative.GetColumnText(stmt, 8), CultureInfo.InvariantCulture),
                        LastSeenUtc = DateTimeOffset.Parse(WinSqliteNative.GetColumnText(stmt, 9), CultureInfo.InvariantCulture),
                        Status = status,
                        Notes = WinSqliteNative.GetColumnText(stmt, 11),
                        ReplyCount = (int)WinSqliteNative.sqlite3_column_int64(stmt, 12),
                        IsNewSincePreviousScan = WinSqliteNative.sqlite3_column_int64(stmt, 13) != 0
                    };

                    string conflicts = WinSqliteNative.GetColumnText(stmt, 3);
                    if (!string.IsNullOrWhiteSpace(conflicts))
                    {
                        foreach (string m in conflicts.Split(';', StringSplitOptions.RemoveEmptyEntries))
                            device.ConflictMacs.Add(m);
                    }

                    list.Add(device);
                }
            }
            finally
            {
                WinSqliteNative.sqlite3_finalize(stmt);
            }

            return list;
        }
    }

    public void DeleteSession(long sessionId)
    {
        lock (_dbLock)
        {
            using var conn = OpenConnection();
            IntPtr stmt1 = Prepare(conn, "DELETE FROM scan_devices WHERE session_id = ?1;");
            try
            {
                BindInt64(stmt1, 1, sessionId);
                WinSqliteNative.sqlite3_step(stmt1);
            }
            finally
            {
                WinSqliteNative.sqlite3_finalize(stmt1);
            }

            IntPtr stmt2 = Prepare(conn, "DELETE FROM scan_sessions WHERE id = ?1;");
            try
            {
                BindInt64(stmt2, 1, sessionId);
                WinSqliteNative.sqlite3_step(stmt2);
            }
            finally
            {
                WinSqliteNative.sqlite3_finalize(stmt2);
            }
        }
    }

    private SqliteConnection OpenConnection()
    {
        int rc = WinSqliteNative.sqlite3_open_v2(
            _dbPath,
            out IntPtr handle,
            WinSqliteNative.SQLITE_OPEN_READWRITE | WinSqliteNative.SQLITE_OPEN_CREATE,
            IntPtr.Zero);

        if (rc != WinSqliteNative.SQLITE_OK || handle == IntPtr.Zero)
        {
            string err = handle != IntPtr.Zero ? WinSqliteNative.GetErrorMessage(handle) : $"SQLite error code {rc}";
            if (handle != IntPtr.Zero) WinSqliteNative.sqlite3_close_v2(handle);
            _logger.Error("SQLite", $"Failed opening database '{_dbPath}': {err}");
            throw new InvalidOperationException($"Failed opening SQLite database: {err}");
        }

        return new SqliteConnection(handle);
    }

    private static void ExecuteNonQuery(SqliteConnection conn, string sql)
    {
        IntPtr stmt = Prepare(conn, sql);
        try
        {
            int rc = WinSqliteNative.sqlite3_step(stmt);
            if (rc != WinSqliteNative.SQLITE_DONE && rc != WinSqliteNative.SQLITE_ROW)
            {
                throw new InvalidOperationException($"SQLite execution error ({rc}): {WinSqliteNative.GetErrorMessage(conn.Handle)}");
            }
        }
        finally
        {
            WinSqliteNative.sqlite3_finalize(stmt);
        }
    }

    private static IntPtr Prepare(SqliteConnection conn, string sql)
    {
        int rc = WinSqliteNative.sqlite3_prepare_v2(conn.Handle, sql, -1, out IntPtr stmt, out _);
        if (rc != WinSqliteNative.SQLITE_OK || stmt == IntPtr.Zero)
        {
            throw new InvalidOperationException($"SQLite prepare error ({rc}): {WinSqliteNative.GetErrorMessage(conn.Handle)}");
        }
        return stmt;
    }

    private static void BindText(IntPtr stmt, int idx, string value)
        => WinSqliteNative.sqlite3_bind_text(stmt, idx, value ?? string.Empty, -1, WinSqliteNative.SQLITE_TRANSIENT);

    private static void BindInt64(IntPtr stmt, int idx, long value)
        => WinSqliteNative.sqlite3_bind_int64(stmt, idx, value);

    private static void BindDouble(IntPtr stmt, int idx, double value)
        => WinSqliteNative.sqlite3_bind_double(stmt, idx, value);

    private sealed class SqliteConnection : IDisposable
    {
        public IntPtr Handle { get; private set; }
        public SqliteConnection(IntPtr handle) => Handle = handle;
        public void Dispose()
        {
            if (Handle != IntPtr.Zero)
            {
                WinSqliteNative.sqlite3_close_v2(Handle);
                Handle = IntPtr.Zero;
            }
        }
    }
}
