using System.Globalization;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;

namespace WinArpExplorer.Core.Storage;

public sealed class SqliteHistoryRepository
{
    private readonly string _dbPath;
    private readonly IAppLogger _logger;
    private readonly object _dbLock = new();

    public SqliteHistoryRepository(string? dbPath = null, IAppLogger? logger = null)
    {
        _logger = logger ?? NullAppLogger.Instance;
        if (dbPath is null)
        {
            AppDataPaths.EnsureMigratedFromLegacy(_logger);
            _dbPath = AppDataPaths.HistoryDbPath;
        }
        else
        {
            _dbPath = dbPath;
        }

        AppDataPaths.EnsureParentDirectory(_dbPath);
        InitializeSchema();
    }

    public string DatabasePath => _dbPath;

    private void InitializeSchema()
    {
        lock (_dbLock)
        {
            using var conn = OpenConnection();
            // Separate PRAGMA calls because sqlite3_prepare_v2 compiles only the first statement.
            ExecuteNonQuery(conn, "PRAGMA journal_mode=WAL;");
            ExecuteNonQuery(conn, "PRAGMA synchronous=NORMAL;");
            ExecuteNonQuery(conn, "PRAGMA foreign_keys=ON;");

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
            ExecuteNonQuery(conn, "CREATE INDEX IF NOT EXISTS idx_scan_sessions_range_status ON scan_sessions(target_range, status, id DESC);");
        }
    }

    public ScanComparisonResult CompareWithLatestPrevious(ScanExecutionResult current)
    {
        ArgumentNullException.ThrowIfNull(current);

        // Do not compare partial/cancelled/failed scans against completed baselines.
        if (current.Summary.Status != ScanRunStatus.Completed)
        {
            return new ScanComparisonResult
            {
                UnchangedDevices = current.Devices
            };
        }

        ScanSessionSummary? prev = GetLatestCompletedSessionForRange(current.Summary.TargetRange, current.Summary.Id);
        if (prev is null)
        {
            return new ScanComparisonResult
            {
                UnchangedDevices = current.Devices
            };
        }

        IReadOnlyList<DiscoveredDevice> prevDevices = GetSessionDevices(prev.Id);
        var prevByIp = new Dictionary<string, DiscoveredDevice>(StringComparer.OrdinalIgnoreCase);
        foreach (DiscoveredDevice d in prevDevices)
            prevByIp.TryAdd(d.IpAddress, d);

        var currentByIp = new Dictionary<string, DiscoveredDevice>(StringComparer.OrdinalIgnoreCase);
        foreach (DiscoveredDevice d in current.Devices)
            currentByIp.TryAdd(d.IpAddress, d);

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

    private ScanSessionSummary? GetLatestCompletedSessionForRange(string targetRange, long excludeSessionId)
    {
        if (string.IsNullOrWhiteSpace(targetRange))
            return null;

        lock (_dbLock)
        {
            using var conn = OpenConnection();
            const string sql = @"
SELECT id, started_at_utc, completed_at_utc, duration_ms, adapter_id, adapter_name,
       local_ip, subnet_mask, gateway_ip, target_range, total_targets,
       devices_found, conflicts_found, new_devices_count, disappeared_devices_count,
       status, error_message
FROM scan_sessions
WHERE status = 'Completed'
  AND target_range = ?1 COLLATE NOCASE
  AND id != ?2
ORDER BY id DESC
LIMIT 1;";

            IntPtr stmt = Prepare(conn, sql);
            try
            {
                BindText(stmt, 1, targetRange);
                BindInt64(stmt, 2, excludeSessionId);
                if (WinSqliteNative.sqlite3_step(stmt) == WinSqliteNative.SQLITE_ROW)
                    return ReadSessionSummaryRow(stmt);
                return null;
            }
            finally
            {
                WinSqliteNative.sqlite3_finalize(stmt);
            }
        }
    }

    public long SaveScanResult(ScanExecutionResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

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
                    BindText(stmt, 1, result.Summary.StartedAtUtc.ToString("O", CultureInfo.InvariantCulture));
                    BindText(stmt, 2, result.Summary.CompletedAtUtc.ToString("O", CultureInfo.InvariantCulture));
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

                IntPtr dStmt = Prepare(conn, insertDeviceSql);
                try
                {
                    foreach (DiscoveredDevice d in result.Devices)
                    {
                        WinSqliteNative.sqlite3_reset(dStmt);
                        WinSqliteNative.sqlite3_clear_bindings(dStmt);

                        BindInt64(dStmt, 1, sessionId);
                        BindText(dStmt, 2, d.IpAddress);
                        BindInt64(dStmt, 3, d.IpNumeric);
                        BindText(dStmt, 4, d.MacAddress);
                        BindText(dStmt, 5, string.Join(";", d.ConflictMacs));
                        BindText(dStmt, 6, d.Vendor);
                        BindText(dStmt, 7, d.Hostname);
                        BindDouble(dStmt, 8, d.ResponseTimeMs);
                        BindText(dStmt, 9, d.InterfaceName);
                        BindText(dStmt, 10, d.FirstSeenUtc.ToString("O", CultureInfo.InvariantCulture));
                        BindText(dStmt, 11, d.LastSeenUtc.ToString("O", CultureInfo.InvariantCulture));
                        BindText(dStmt, 12, d.Status.ToString());
                        BindText(dStmt, 13, d.Notes);
                        BindInt64(dStmt, 14, d.ReplyCount);
                        BindInt64(dStmt, 15, d.IsNewSincePreviousScan ? 1 : 0);

                        int rc = WinSqliteNative.sqlite3_step(dStmt);
                        if (rc != WinSqliteNative.SQLITE_DONE)
                            throw new InvalidOperationException($"Failed inserting device '{d.IpAddress}': {WinSqliteNative.GetErrorMessage(conn.Handle)}");
                    }
                }
                finally
                {
                    WinSqliteNative.sqlite3_finalize(dStmt);
                }

                ExecuteNonQuery(conn, "COMMIT;");
                return sessionId;
            }
            catch
            {
                try { ExecuteNonQuery(conn, "ROLLBACK;"); } catch (Exception rbEx) { _logger.Debug("SQLite", $"Rollback failed: {rbEx.Message}"); }
                throw;
            }
        }
    }

    public List<ScanSessionSummary> GetRecentSessions(int limit = 50)
    {
        if (limit <= 0)
            return new List<ScanSessionSummary>();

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
                    list.Add(ReadSessionSummaryRow(stmt));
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
                    if (!Enum.TryParse(WinSqliteNative.GetColumnText(stmt, 10), ignoreCase: true, out DeviceStatus status))
                        status = DeviceStatus.Online;

                    var device = new DiscoveredDevice
                    {
                        IpAddress = WinSqliteNative.GetColumnText(stmt, 0),
                        IpNumeric = (uint)WinSqliteNative.sqlite3_column_int64(stmt, 1),
                        MacAddress = WinSqliteNative.GetColumnText(stmt, 2),
                        Vendor = WinSqliteNative.GetColumnText(stmt, 4),
                        Hostname = WinSqliteNative.GetColumnText(stmt, 5),
                        ResponseTimeMs = WinSqliteNative.sqlite3_column_double(stmt, 6),
                        InterfaceName = WinSqliteNative.GetColumnText(stmt, 7),
                        FirstSeenUtc = ParseTimestampSafe(WinSqliteNative.GetColumnText(stmt, 8)),
                        LastSeenUtc = ParseTimestampSafe(WinSqliteNative.GetColumnText(stmt, 9)),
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

    public List<StoredDeviceSummary> GetAllUniqueDevices()
    {
        lock (_dbLock)
        {
            using var conn = OpenConnection();
            const string sql = @"
SELECT
    ip_address,
    ip_numeric,
    UPPER(mac_address) AS mac_norm,
    COALESCE(MAX(NULLIF(NULLIF(vendor, ''), 'Unknown')), 'Unknown') AS vendor_best,
    COALESCE(MAX(NULLIF(NULLIF(hostname, ''), '-')), '') AS hostname_best,
    MIN(first_seen_utc) AS first_seen,
    MAX(last_seen_utc) AS last_seen,
    COUNT(DISTINCT session_id) AS session_count,
    SUM(reply_count) AS total_replies,
    COALESCE(MIN(CASE WHEN response_time_ms > 0 THEN response_time_ms END), 0.0) AS best_rtt,
    MAX(CASE WHEN status = 'Conflict' OR conflict_macs != '' THEN 1 ELSE 0 END) AS had_conflict,
    MAX(interface_name) AS iface_latest,
    MAX(notes) AS notes_latest
FROM scan_devices
WHERE ip_address != '' AND mac_address != ''
GROUP BY ip_address, UPPER(mac_address)
ORDER BY ip_numeric ASC, mac_norm ASC;";

            var list = new List<StoredDeviceSummary>();
            IntPtr stmt = Prepare(conn, sql);
            try
            {
                while (WinSqliteNative.sqlite3_step(stmt) == WinSqliteNative.SQLITE_ROW)
                {
                    long rawReplies = WinSqliteNative.sqlite3_column_int64(stmt, 8);
                    int totalReplies = rawReplies > int.MaxValue ? int.MaxValue : (int)Math.Max(0, rawReplies);

                    list.Add(new StoredDeviceSummary
                    {
                        IpAddress = WinSqliteNative.GetColumnText(stmt, 0),
                        IpNumeric = (uint)WinSqliteNative.sqlite3_column_int64(stmt, 1),
                        MacAddress = WinSqliteNative.GetColumnText(stmt, 2),
                        Vendor = WinSqliteNative.GetColumnText(stmt, 3),
                        Hostname = WinSqliteNative.GetColumnText(stmt, 4),
                        FirstSeenUtc = ParseTimestampSafe(WinSqliteNative.GetColumnText(stmt, 5)),
                        LastSeenUtc = ParseTimestampSafe(WinSqliteNative.GetColumnText(stmt, 6)),
                        SessionCount = (int)Math.Clamp(WinSqliteNative.sqlite3_column_int64(stmt, 7), 0, int.MaxValue),
                        TotalReplies = totalReplies,
                        ResponseTimeMs = WinSqliteNative.sqlite3_column_double(stmt, 9),
                        HadConflict = WinSqliteNative.sqlite3_column_int64(stmt, 10) != 0,
                        InterfaceName = WinSqliteNative.GetColumnText(stmt, 11),
                        Notes = WinSqliteNative.GetColumnText(stmt, 12)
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

    public void DeleteSession(long sessionId)
    {
        lock (_dbLock)
        {
            using var conn = OpenConnection();
            ExecuteNonQuery(conn, "BEGIN TRANSACTION;");
            try
            {
                ExecuteDeleteBySession(conn, "DELETE FROM scan_devices WHERE session_id = ?1;", sessionId);
                ExecuteDeleteBySession(conn, "DELETE FROM scan_sessions WHERE id = ?1;", sessionId);
                ExecuteNonQuery(conn, "COMMIT;");
            }
            catch
            {
                try { ExecuteNonQuery(conn, "ROLLBACK;"); } catch (Exception rbEx) { _logger.Debug("SQLite", $"Delete rollback failed: {rbEx.Message}"); }
                throw;
            }
        }
    }

    public int DeleteSessions(IEnumerable<long> sessionIds)
    {
        ArgumentNullException.ThrowIfNull(sessionIds);
        List<long> ids = sessionIds.Distinct().ToList();
        if (ids.Count == 0)
            return 0;

        lock (_dbLock)
        {
            using var conn = OpenConnection();
            ExecuteNonQuery(conn, "BEGIN TRANSACTION;");
            try
            {
                IntPtr delDevicesStmt = Prepare(conn, "DELETE FROM scan_devices WHERE session_id = ?1;");
                IntPtr delSessionStmt = Prepare(conn, "DELETE FROM scan_sessions WHERE id = ?1;");
                int deletedSessions = 0;
                try
                {
                    foreach (long id in ids)
                    {
                        WinSqliteNative.sqlite3_reset(delDevicesStmt);
                        WinSqliteNative.sqlite3_clear_bindings(delDevicesStmt);
                        BindInt64(delDevicesStmt, 1, id);
                        int rcDev = WinSqliteNative.sqlite3_step(delDevicesStmt);
                        if (rcDev != WinSqliteNative.SQLITE_DONE)
                            throw new InvalidOperationException($"SQLite delete error ({rcDev}): {WinSqliteNative.GetErrorMessage(conn.Handle)}");

                        WinSqliteNative.sqlite3_reset(delSessionStmt);
                        WinSqliteNative.sqlite3_clear_bindings(delSessionStmt);
                        BindInt64(delSessionStmt, 1, id);
                        int rcSes = WinSqliteNative.sqlite3_step(delSessionStmt);
                        if (rcSes != WinSqliteNative.SQLITE_DONE)
                            throw new InvalidOperationException($"SQLite delete error ({rcSes}): {WinSqliteNative.GetErrorMessage(conn.Handle)}");

                        deletedSessions += WinSqliteNative.sqlite3_changes(conn.Handle);
                    }
                }
                finally
                {
                    WinSqliteNative.sqlite3_finalize(delDevicesStmt);
                    WinSqliteNative.sqlite3_finalize(delSessionStmt);
                }

                ExecuteNonQuery(conn, "COMMIT;");
                return deletedSessions;
            }
            catch
            {
                try { ExecuteNonQuery(conn, "ROLLBACK;"); } catch (Exception rbEx) { _logger.Debug("SQLite", $"Batch delete rollback failed: {rbEx.Message}"); }
                throw;
            }
        }
    }

    public int DeleteAllSessions()
    {
        lock (_dbLock)
        {
            using var conn = OpenConnection();
            ExecuteNonQuery(conn, "BEGIN TRANSACTION;");
            try
            {
                ExecuteNonQuery(conn, "DELETE FROM scan_devices;");
                ExecuteNonQuery(conn, "DELETE FROM scan_sessions;");
                int deletedSessions = WinSqliteNative.sqlite3_changes(conn.Handle);
                ExecuteNonQuery(conn, "COMMIT;");
                CompactDatabaseCore(conn);
                return deletedSessions;
            }
            catch
            {
                try { ExecuteNonQuery(conn, "ROLLBACK;"); } catch (Exception rbEx) { _logger.Debug("SQLite", $"Clear-all rollback failed: {rbEx.Message}"); }
                throw;
            }
        }
    }

    public long GetDatabaseSizeBytes()
    {
        long total = 0;
        foreach (string path in new[] { _dbPath, _dbPath + "-wal", _dbPath + "-shm" })
        {
            try
            {
                if (File.Exists(path))
                    total += new FileInfo(path).Length;
            }
            catch
            {
                // Ignore transient stat errors
            }
        }
        return total;
    }

    public (long BytesBefore, long BytesAfter) CompactDatabase()
    {
        lock (_dbLock)
        {
            long before = GetDatabaseSizeBytes();
            using (var conn = OpenConnection())
            {
                CompactDatabaseCore(conn);
            }
            long after = GetDatabaseSizeBytes();
            return (before, after);
        }
    }

    public int PruneOldSessions(int maxSessions)
    {
        if (maxSessions <= 0)
            return 0;

        lock (_dbLock)
        {
            using var conn = OpenConnection();
            ExecuteNonQuery(conn, "BEGIN TRANSACTION;");
            try
            {
                const string deleteDevicesSql = @"
DELETE FROM scan_devices
WHERE session_id IN (
    SELECT id FROM scan_sessions
    ORDER BY id DESC
    LIMIT -1 OFFSET ?1
);";
                const string deleteSessionsSql = @"
DELETE FROM scan_sessions
WHERE id IN (
    SELECT id FROM scan_sessions
    ORDER BY id DESC
    LIMIT -1 OFFSET ?1
);";

                IntPtr dStmt = Prepare(conn, deleteDevicesSql);
                try
                {
                    BindInt64(dStmt, 1, maxSessions);
                    int rc = WinSqliteNative.sqlite3_step(dStmt);
                    if (rc != WinSqliteNative.SQLITE_DONE)
                        throw new InvalidOperationException($"SQLite prune devices error ({rc}): {WinSqliteNative.GetErrorMessage(conn.Handle)}");
                }
                finally
                {
                    WinSqliteNative.sqlite3_finalize(dStmt);
                }

                int deletedSessions;
                IntPtr sStmt = Prepare(conn, deleteSessionsSql);
                try
                {
                    BindInt64(sStmt, 1, maxSessions);
                    int rc = WinSqliteNative.sqlite3_step(sStmt);
                    if (rc != WinSqliteNative.SQLITE_DONE)
                        throw new InvalidOperationException($"SQLite prune sessions error ({rc}): {WinSqliteNative.GetErrorMessage(conn.Handle)}");
                    deletedSessions = WinSqliteNative.sqlite3_changes(conn.Handle);
                }
                finally
                {
                    WinSqliteNative.sqlite3_finalize(sStmt);
                }

                ExecuteNonQuery(conn, "COMMIT;");
                return deletedSessions;
            }
            catch
            {
                try { ExecuteNonQuery(conn, "ROLLBACK;"); } catch (Exception rbEx) { _logger.Debug("SQLite", $"Prune rollback failed: {rbEx.Message}"); }
                throw;
            }
        }
    }

    private void CompactDatabaseCore(SqliteConnection conn)
    {
        try
        {
            ExecuteNonQuery(conn, "PRAGMA wal_checkpoint(TRUNCATE);");
            ExecuteNonQuery(conn, "VACUUM;");
            ExecuteNonQuery(conn, "PRAGMA wal_checkpoint(TRUNCATE);");
        }
        catch (Exception ex)
        {
            _logger.Warn("SQLite", "Database compaction failed.", ex);
            throw;
        }
    }

    private static void ExecuteDeleteBySession(SqliteConnection conn, string sql, long sessionId)
    {
        IntPtr stmt = Prepare(conn, sql);
        try
        {
            BindInt64(stmt, 1, sessionId);
            int rc = WinSqliteNative.sqlite3_step(stmt);
            if (rc != WinSqliteNative.SQLITE_DONE)
                throw new InvalidOperationException($"SQLite delete error ({rc}): {WinSqliteNative.GetErrorMessage(conn.Handle)}");
        }
        finally
        {
            WinSqliteNative.sqlite3_finalize(stmt);
        }
    }

    private static ScanSessionSummary ReadSessionSummaryRow(IntPtr stmt)
    {
        if (!Enum.TryParse(WinSqliteNative.GetColumnText(stmt, 15), ignoreCase: true, out ScanRunStatus status))
            status = ScanRunStatus.Failed;

        return new ScanSessionSummary
        {
            Id = WinSqliteNative.sqlite3_column_int64(stmt, 0),
            StartedAtUtc = ParseTimestampSafe(WinSqliteNative.GetColumnText(stmt, 1)),
            CompletedAtUtc = ParseTimestampSafe(WinSqliteNative.GetColumnText(stmt, 2)),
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
        };
    }

    private static DateTimeOffset ParseTimestampSafe(string text)
        => DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset dto)
            ? dto
            : DateTimeOffset.MinValue;

    private SqliteConnection OpenConnection()
    {
        WinSqliteNative.EnsureResolverRegistered();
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

        WinSqliteNative.sqlite3_busy_timeout(handle, 5000);
        var conn = new SqliteConnection(handle);
        ExecuteNonQuery(conn, "PRAGMA foreign_keys=ON;");
        return conn;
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
