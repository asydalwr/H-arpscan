using System.Runtime.InteropServices;
using System.Text;

namespace WinArpExplorer.Core.Npcap;

internal static class NpcapNative
{
    public const int PCAP_ERRBUF_SIZE = 256;
    public const int DLT_EN10MB = 1;
    public const uint PCAP_NETMASK_UNKNOWN = 0xFFFFFFFF;

    private static int _dllDirectoryInitialized;
    private static readonly string NpcapSystemDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System),
        "Npcap");

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetDllDirectory(string lpPathName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryW(string lpLibFileName);

    public static void EnsureNpcapDllDirectory()
    {
        if (Interlocked.Exchange(ref _dllDirectoryInitialized, 1) == 0)
        {
            if (Directory.Exists(NpcapSystemDir))
            {
                SetDllDirectory(NpcapSystemDir);
            }
        }
    }

    public static bool TryProbeWpcapLoad(out string? resolvedPath, out string? error)
    {
        resolvedPath = null;
        error = null;

        try
        {
            EnsureNpcapDllDirectory();
            string candidate = Path.Combine(NpcapSystemDir, "wpcap.dll");
            if (File.Exists(candidate))
            {
                IntPtr h = LoadLibraryW(candidate);
                if (h != IntPtr.Zero)
                {
                    resolvedPath = candidate;
                    return true;
                }
            }

            string fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "wpcap.dll");
            if (File.Exists(fallback))
            {
                IntPtr h = LoadLibraryW(fallback);
                if (h != IntPtr.Zero)
                {
                    resolvedPath = fallback;
                    return true;
                }
            }

            error = "wpcap.dll was not found or could not be loaded.";
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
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
