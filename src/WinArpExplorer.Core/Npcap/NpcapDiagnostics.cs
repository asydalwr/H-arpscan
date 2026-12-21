using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;

namespace WinArpExplorer.Core.Npcap;

public sealed class NpcapDiagnosticsService
{
    private readonly IPacketCaptureProvider _captureProvider;
    private readonly IAppLogger _logger;

    public NpcapDiagnosticsService(IPacketCaptureProvider captureProvider, IAppLogger? logger = null)
    {
        _captureProvider = captureProvider;
        _logger = logger ?? NullAppLogger.Instance;
    }

    public static bool IsCurrentProcessAdministrator()
    {
        if (!OperatingSystem.IsWindows())
            return false;

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public NpcapStatusInfo Inspect()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new NpcapStatusInfo
            {
                IsInstalled = false,
                DiagnosticCode = "NOT_WINDOWS",
                DiagnosticMessage = "Npcap diagnostics are only supported on Windows."
            };
        }

        string systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string npcapDir = Path.Combine(systemDir, "Npcap");

        string wpcapCandidate = File.Exists(Path.Combine(npcapDir, "wpcap.dll"))
            ? Path.Combine(npcapDir, "wpcap.dll")
            : Path.Combine(systemDir, "wpcap.dll");

        string packetCandidate = File.Exists(Path.Combine(npcapDir, "Packet.dll"))
            ? Path.Combine(npcapDir, "Packet.dll")
            : Path.Combine(systemDir, "Packet.dll");

        bool wpcapExists = File.Exists(wpcapCandidate);
        bool packetExists = File.Exists(packetCandidate);

        string dllVersion = string.Empty;
        if (wpcapExists)
        {
            try
            {
                var vi = FileVersionInfo.GetVersionInfo(wpcapCandidate);
                dllVersion = vi.FileVersion ?? vi.ProductVersion ?? string.Empty;
            }
            catch { }
        }

        bool adminOnly = false;
        bool winPcapCompat = false;
        ReadNpcapRegistry(ref adminOnly, ref winPcapCompat);

        (bool serviceExists, bool serviceRunning, string serviceState) = QueryNpcapServiceStatus();

        bool isAdmin = IsCurrentProcessAdministrator();
        bool loaded = _captureProvider.IsAvailable(out string? loadError);

        string libpcapVersion = string.Empty;
        int deviceCount = 0;
        bool canCapture = false;
        string diagCode = "OK";
        string diagMsg = "Npcap is installed, running, and ready.";

        if (!wpcapExists || !packetExists)
        {
            diagCode = "NPCAP_NOT_INSTALLED";
            diagMsg = "Npcap is not installed (wpcap.dll or Packet.dll not found). Install Npcap from https://npcap.com/#download to enable raw Ethernet ARP scanning.";
        }
        else if (!serviceExists || !serviceRunning)
        {
            diagCode = "NPCAP_SERVICE_NOT_RUNNING";
            diagMsg = $"Npcap driver service state is '{serviceState}'. Ensure the Npcap service is started (sc start npcap) or reinstall Npcap.";
        }
        else if (!loaded)
        {
            diagCode = "NPCAP_LOAD_FAILED";
            diagMsg = loadError ?? "Unable to load wpcap.dll.";
        }
        else
        {
            try
            {
                libpcapVersion = NpcapNative.PtrToStringSafe(NpcapNative.pcap_lib_version());
            }
            catch { }

            if (adminOnly && !isAdmin)
            {
                diagCode = "ELEVATION_REQUIRED";
                diagMsg = "Npcap is configured in 'Restrict Npcap driver's access to Administrators only' mode. Run H-arpscan as Administrator to capture and send ARP packets.";
            }
            else
            {
                try
                {
                    var devices = _captureProvider.ListDevices();
                    deviceCount = devices.Count;
                    canCapture = deviceCount > 0;
                    if (!canCapture)
                    {
                        diagCode = "NO_CAPTURE_DEVICES";
                        diagMsg = isAdmin
                            ? "Npcap loaded, but no packet capture interfaces were returned."
                            : "Npcap returned no capture devices. Running as Administrator may be required.";
                    }
                }
                catch (NpcapAccessDeniedException ex)
                {
                    diagCode = "ELEVATION_REQUIRED";
                    diagMsg = ex.Message;
                }
                catch (Exception ex)
                {
                    diagCode = "NPCAP_ENUM_ERROR";
                    diagMsg = ex.Message;
                    _logger.Warn("Diagnostics", "Npcap device enumeration check failed.", ex);
                }
            }
        }

        return new NpcapStatusInfo
        {
            IsInstalled = wpcapExists && packetExists,
            IsWpcapLoaded = loaded,
            IsPacketDllPresent = packetExists,
            IsServiceRunning = serviceRunning,
            ServiceState = serviceState,
            Version = string.IsNullOrWhiteSpace(dllVersion) ? (wpcapExists ? "Installed" : "Not Installed") : dllVersion,
            LibpcapVersionString = libpcapVersion,
            WpcapPath = wpcapExists ? wpcapCandidate : string.Empty,
            PacketDllPath = packetExists ? packetCandidate : string.Empty,
            AdminOnlyMode = adminOnly,
            WinPcapCompatibleMode = winPcapCompat,
            IsAdministrator = isAdmin,
            CanCapture = canCapture,
            DetectedNpcapDevices = deviceCount,
            DiagnosticCode = diagCode,
            DiagnosticMessage = diagMsg
        };
    }

    private static void ReadNpcapRegistry(ref bool adminOnly, ref bool winPcapCompat)
    {
        if (!OperatingSystem.IsWindows()) return;

        bool foundAdminOnly = false;
        bool foundCompat = false;
        string[] keys = { @"SOFTWARE\WOW6432Node\Npcap", @"SOFTWARE\Npcap" };
        foreach (string subKey in keys)
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(subKey);
                if (key is null) continue;
                if (!foundAdminOnly && key.GetValue("AdminOnly") is int ao)
                {
                    adminOnly = ao != 0;
                    foundAdminOnly = true;
                }
                if (!foundCompat && key.GetValue("WinPcapCompatible") is int wc)
                {
                    winPcapCompat = wc != 0;
                    foundCompat = true;
                }
                if (foundAdminOnly && foundCompat)
                    return;
            }
            catch
            {
                // Registry key may be restricted or missing
            }
        }
    }

    private static (bool Exists, bool Running, string State) QueryNpcapServiceStatus()
    {
        if (!OperatingSystem.IsWindows())
            return (false, false, "Unsupported");

        IntPtr scm = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
        if (scm == IntPtr.Zero)
            return (false, false, "Unknown");

        try
        {
            IntPtr svc = OpenServiceW(scm, "npcap", SERVICE_QUERY_STATUS);
            if (svc == IntPtr.Zero)
                return (false, false, "NotInstalled");

            try
            {
                if (QueryServiceStatus(svc, out SERVICE_STATUS status))
                {
                    string state = status.dwCurrentState switch
                    {
                        1 => "Stopped",
                        2 => "StartPending",
                        3 => "StopPending",
                        4 => "Running",
                        5 => "ContinuePending",
                        6 => "PausePending",
                        7 => "Paused",
                        _ => $"State({status.dwCurrentState})"
                    };
                    return (true, status.dwCurrentState == 4, state);
                }
                return (true, false, "QueryFailed");
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_QUERY_STATUS = 0x0004;

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool QueryServiceStatus(IntPtr hService, out SERVICE_STATUS lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);
}
