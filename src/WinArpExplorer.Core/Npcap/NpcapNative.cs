using System.Runtime.InteropServices;
using System.Text;

namespace WinArpExplorer.Core.Npcap;

internal static class NpcapNative
{
    public const int PCAP_ERRBUF_SIZE = 256;
    public const int DLT_EN10MB = 1;
    public const uint PCAP_NETMASK_UNKNOWN = 0xFFFFFFFF;

    private const uint LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR = 0x00000100;
    private const uint LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x00001000;

    private static int _resolverRegistered;
    private static IntPtr _cachedWpcapHandle;
    private static readonly object LoadLock = new();
    private static readonly string SystemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
    private static readonly string NpcapSystemDir = Path.Combine(SystemDir, "Npcap");

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr LoadLibraryExW(string lpLibFileName, IntPtr hFile, uint dwFlags);

    static NpcapNative()
    {
        EnsureResolverRegistered();
    }

    public static void EnsureResolverRegistered()
    {
        if (Interlocked.Exchange(ref _resolverRegistered, 1) == 0)
        {
            NativeLibrary.SetDllImportResolver(typeof(NpcapNative).Assembly, (libraryName, _, _) =>
            {
                if (!string.Equals(libraryName, "wpcap.dll", StringComparison.OrdinalIgnoreCase))
                    return IntPtr.Zero;

                return TryLoadWpcapHandle(out _, out _);
            });
        }
    }

    public static bool TryProbeWpcapLoad(out string? resolvedPath, out string? error)
    {
        EnsureResolverRegistered();
        IntPtr handle = TryLoadWpcapHandle(out resolvedPath, out error);
        return handle != IntPtr.Zero;
    }

    private static IntPtr TryLoadWpcapHandle(out string? resolvedPath, out string? error)
    {
        resolvedPath = null;
        error = null;

        if (!OperatingSystem.IsWindows())
        {
            error = "Npcap wpcap.dll is only supported on Windows.";
            return IntPtr.Zero;
        }

        lock (LoadLock)
        {
            string candidate = Path.Combine(NpcapSystemDir, "wpcap.dll");
            string fallback = Path.Combine(SystemDir, "wpcap.dll");

            if (_cachedWpcapHandle != IntPtr.Zero)
            {
                resolvedPath = File.Exists(candidate) ? candidate : fallback;
                return _cachedWpcapHandle;
            }

            try
            {
                if (File.Exists(candidate))
                {
                    IntPtr h = LoadLibraryExW(candidate, IntPtr.Zero, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
                    if (h != IntPtr.Zero)
                    {
                        _cachedWpcapHandle = h;
                        resolvedPath = candidate;
                        return h;
                    }
                }

                if (File.Exists(fallback))
                {
                    IntPtr h = LoadLibraryExW(fallback, IntPtr.Zero, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
                    if (h != IntPtr.Zero)
                    {
                        _cachedWpcapHandle = h;
                        resolvedPath = fallback;
                        return h;
                    }
                }

                error = "wpcap.dll was not found or could not be loaded.";
                return IntPtr.Zero;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return IntPtr.Zero;
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PcapIf
    {
        public IntPtr next;
        public IntPtr name;
        public IntPtr description;
        public IntPtr addresses;
        public uint flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TimeVal
    {
        public int tv_sec;
        public int tv_usec;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PcapPktHdr
    {
        public TimeVal ts;
        public uint caplen;
        public uint len;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct BpfProgram
    {
        public uint bf_len;
        public IntPtr bf_insns;
    }

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int pcap_findalldevs(out IntPtr alldevsp, [Out] byte[] errbuf);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern void pcap_freealldevs(IntPtr alldevs);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr pcap_open_live(
        [MarshalAs(UnmanagedType.LPStr)] string device,
        int snaplen,
        int promisc,
        int to_ms,
        [Out] byte[] errbuf);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int pcap_datalink(IntPtr p);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int pcap_compile(
        IntPtr p,
        ref BpfProgram fp,
        [MarshalAs(UnmanagedType.LPStr)] string str,
        int optimize,
        uint netmask);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int pcap_setfilter(IntPtr p, ref BpfProgram fp);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern void pcap_freecode(ref BpfProgram fp);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int pcap_sendpacket(IntPtr p, byte[] buf, int size);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int pcap_next_ex(IntPtr p, out IntPtr pkt_header, out IntPtr pkt_data);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern void pcap_breakloop(IntPtr p);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern void pcap_close(IntPtr p);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr pcap_geterr(IntPtr p);

    [DllImport("wpcap.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr pcap_lib_version();

    public static string DecodeErrBuf(byte[] errbuf)
    {
        int len = Array.IndexOf(errbuf, (byte)0);
        if (len < 0) len = errbuf.Length;
        return Encoding.UTF8.GetString(errbuf, 0, len);
    }

    public static string PtrToStringSafe(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero) return string.Empty;
        return Marshal.PtrToStringUTF8(ptr) ?? Marshal.PtrToStringAnsi(ptr) ?? string.Empty;
    }
}
