using System.Runtime.InteropServices;

namespace WinArpExplorer.Core.Storage;

internal static class WinSqliteNative
{
    private const string DllName = "winsqlite3.dll";

    public const int SQLITE_OK = 0;
    public const int SQLITE_ROW = 100;
    public const int SQLITE_DONE = 101;
    public const int SQLITE_NULL = 5;

    public const int SQLITE_OPEN_READWRITE = 0x00000002;
    public const int SQLITE_OPEN_CREATE = 0x00000004;
    public static readonly IntPtr SQLITE_TRANSIENT = new(-1);

    static WinSqliteNative()
    {
        EnsureResolverRegistered();
    }

    /// <summary>
    /// Ensures the shared assembly-wide <see cref="NativeLibrary"/> resolver is registered
    /// for Windows (System32 winsqlite3.dll) as well as Linux/macOS (libsqlite3).
    /// </summary>
    public static void EnsureResolverRegistered()
    {
        CoreNativeLibraryResolver.EnsureRegistered();
    }

    internal static IntPtr ResolveSqliteHandle(System.Reflection.Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (OperatingSystem.IsWindows())
        {
            if (NativeLibrary.TryLoad(DllName, assembly, DllImportSearchPath.System32, out IntPtr winHandle))
                return winHandle;
            return IntPtr.Zero;
        }

        string[] unixCandidates = OperatingSystem.IsMacOS()
            ? new[] { "libsqlite3.dylib", "/usr/lib/libsqlite3.dylib" }
            : new[] { "libsqlite3.so.0", "libsqlite3.so", "sqlite3" };

        foreach (string candidate in unixCandidates)
        {
            if (NativeLibrary.TryLoad(candidate, assembly, searchPath, out IntPtr unixHandle))
                return unixHandle;
        }

        return IntPtr.Zero;
    }

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_open_v2(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string filename,
        out IntPtr ppDb,
        int flags,
        IntPtr zVfs);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_close_v2(IntPtr db);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_busy_timeout(IntPtr db, int ms);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_prepare_v2(
        IntPtr db,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string zSql,
        int nByte,
        out IntPtr ppStmt,
        out IntPtr pzTail);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_step(IntPtr pStmt);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_reset(IntPtr pStmt);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_clear_bindings(IntPtr pStmt);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_finalize(IntPtr pStmt);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_bind_text(
        IntPtr pStmt,
        int index,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string value,
        int nBytes,
        IntPtr destructor);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_bind_int64(IntPtr pStmt, int index, long value);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_bind_double(IntPtr pStmt, int index, double value);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_column_type(IntPtr pStmt, int iCol);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr sqlite3_column_text(IntPtr pStmt, int iCol);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern long sqlite3_column_int64(IntPtr pStmt, int iCol);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern double sqlite3_column_double(IntPtr pStmt, int iCol);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern long sqlite3_last_insert_rowid(IntPtr db);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_changes(IntPtr db);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr sqlite3_errmsg(IntPtr db);

    public static string GetErrorMessage(IntPtr db)
    {
        if (db == IntPtr.Zero) return "SQLite handle is null.";
        IntPtr ptr = sqlite3_errmsg(db);
        return ptr == IntPtr.Zero ? "Unknown SQLite error." : (Marshal.PtrToStringUTF8(ptr) ?? "Unknown SQLite error.");
    }

    public static string GetColumnText(IntPtr stmt, int col)
    {
        if (sqlite3_column_type(stmt, col) == SQLITE_NULL)
            return string.Empty;
        IntPtr ptr = sqlite3_column_text(stmt, col);
        return ptr == IntPtr.Zero ? string.Empty : (Marshal.PtrToStringUTF8(ptr) ?? string.Empty);
    }
}
