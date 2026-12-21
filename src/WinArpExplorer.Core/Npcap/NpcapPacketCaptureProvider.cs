using System.Runtime.InteropServices;
using WinArpExplorer.Core.Logging;

namespace WinArpExplorer.Core.Npcap;

public sealed class NpcapPacketCaptureProvider : IPacketCaptureProvider
{
    private readonly IAppLogger _logger;

    public NpcapPacketCaptureProvider(IAppLogger? logger = null)
    {
        _logger = logger ?? NullAppLogger.Instance;
    }

    public bool IsAvailable(out string? errorMessage)
    {
        bool ok = NpcapNative.TryProbeWpcapLoad(out _, out errorMessage);
        return ok;
    }

    public IReadOnlyList<NpcapDeviceInfo> ListDevices()
    {
        if (!NpcapNative.TryProbeWpcapLoad(out _, out string? loadErr))
        {
            throw new NpcapUnavailableException(loadErr ?? "Npcap wpcap.dll is not available.");
        }

        byte[] errbuf = new byte[NpcapNative.PCAP_ERRBUF_SIZE];
        int res = NpcapNative.pcap_findalldevs(out IntPtr alldevs, errbuf);
        if (res != 0)
        {
            string err = NpcapNative.DecodeErrBuf(errbuf);
            _logger.Error("Npcap", $"pcap_findalldevs failed: {err}");
            if (IsPermissionMessage(err))
                throw new NpcapAccessDeniedException($"Access denied enumerating Npcap devices: {err}");
            throw new NpcapAdapterException($"pcap_findalldevs failed: {err}");
        }

        var list = new List<NpcapDeviceInfo>();
        try
        {
            IntPtr cur = alldevs;
            while (cur != IntPtr.Zero)
            {
                var dev = Marshal.PtrToStructure<NpcapNative.PcapIf>(cur);
                string name = NpcapNative.PtrToStringSafe(dev.name);
                string desc = NpcapNative.PtrToStringSafe(dev.description);

                if (!string.IsNullOrWhiteSpace(name))
                {
                    list.Add(new NpcapDeviceInfo
                    {
                        Name = name,
                        Description = desc,
                        Flags = dev.flags
                    });
                }

                cur = dev.next;
            }
        }
        finally
        {
            if (alldevs != IntPtr.Zero)
            {
                NpcapNative.pcap_freealldevs(alldevs);
            }
        }

        return list;
    }

    public IPacketCaptureAdapter OpenLive(
        string deviceName,
        int snapLength = 65535,
        bool promiscuous = true,
        int readTimeoutMs = 50)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceName);

        if (!NpcapNative.TryProbeWpcapLoad(out _, out string? loadErr))
        {
            throw new NpcapUnavailableException(loadErr ?? "Npcap wpcap.dll is not available.");
        }

        byte[] errbuf = new byte[NpcapNative.PCAP_ERRBUF_SIZE];
        IntPtr handle = NpcapNative.pcap_open_live(
            deviceName,
            snapLength,
            promiscuous ? 1 : 0,
            readTimeoutMs,
            errbuf);

        if (handle == IntPtr.Zero)
        {
            string err = NpcapNative.DecodeErrBuf(errbuf);
            _logger.Error("Npcap", $"pcap_open_live('{deviceName}') failed: {err}");
            if (IsPermissionMessage(err))
                throw new NpcapAccessDeniedException($"Administrator privileges or Npcap capture permissions are required to open '{deviceName}': {err}");
            throw new NpcapAdapterException($"Failed to open Npcap device '{deviceName}': {err}");
        }

        int dlt = NpcapNative.pcap_datalink(handle);
        if (dlt != NpcapNative.DLT_EN10MB)
        {
            NpcapNative.pcap_close(handle);
            throw new NpcapAdapterException($"Device '{deviceName}' uses unsupported link-layer type ({dlt}); Ethernet (DLT_EN10MB = 1) is required for ARP scanning.");
        }

        return new NpcapLiveAdapter(handle, deviceName, dlt, _logger);
    }

    private static bool IsPermissionMessage(string err)
    {
        return err.Contains("Access is denied", StringComparison.OrdinalIgnoreCase) ||
               err.Contains("privilege", StringComparison.OrdinalIgnoreCase) ||
               err.Contains("admin", StringComparison.OrdinalIgnoreCase) ||
               err.Contains("permission", StringComparison.OrdinalIgnoreCase);
    }

    private sealed class NpcapLiveAdapter : IPacketCaptureAdapter
    {
        private readonly object _sync = new();
        private IntPtr _handle;
        private int _activeCalls;
        private bool _disposed;
        private readonly IAppLogger _logger;

        public string DeviceName { get; }
        public int DataLinkType { get; }

        public NpcapLiveAdapter(IntPtr handle, string deviceName, int dataLinkType, IAppLogger logger)
        {
            _handle = handle;
            DeviceName = deviceName;
            DataLinkType = dataLinkType;
            _logger = logger;
        }

        private IntPtr AcquireHandle()
        {
            lock (_sync)
            {
                if (_disposed || _handle == IntPtr.Zero)
                    return IntPtr.Zero;
                _activeCalls++;
                return _handle;
            }
        }

        private void ReleaseHandle()
        {
            IntPtr closeDeferred = IntPtr.Zero;
            lock (_sync)
            {
                _activeCalls--;
                if (_activeCalls == 0)
                {
                    if (_disposed && _handle != IntPtr.Zero)
                    {
                        closeDeferred = _handle;
                        _handle = IntPtr.Zero;
                    }
                    Monitor.PulseAll(_sync);
                }
            }

            if (closeDeferred != IntPtr.Zero)
            {
                CloseNativeHandle(closeDeferred);
            }
        }

        public void SetBpfFilter(string filterExpression)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(filterExpression);
            IntPtr handle = AcquireHandle();
            if (handle == IntPtr.Zero)
                throw new ObjectDisposedException(nameof(NpcapLiveAdapter));

            try
            {
                var program = new NpcapNative.BpfProgram();
                if (NpcapNative.pcap_compile(handle, ref program, filterExpression, 1, NpcapNative.PCAP_NETMASK_UNKNOWN) != 0)
                {
                    string err = NpcapNative.PtrToStringSafe(NpcapNative.pcap_geterr(handle));
                    throw new NpcapAdapterException($"pcap_compile('{filterExpression}') failed: {err}");
                }

                try
                {
                    if (NpcapNative.pcap_setfilter(handle, ref program) != 0)
                    {
                        string err = NpcapNative.PtrToStringSafe(NpcapNative.pcap_geterr(handle));
                        throw new NpcapAdapterException($"pcap_setfilter('{filterExpression}') failed: {err}");
                    }
                }
                finally
                {
                    NpcapNative.pcap_freecode(ref program);
                }
            }
            finally
            {
                ReleaseHandle();
            }
        }

        public void SendPacket(ReadOnlySpan<byte> frame)
        {
            if (frame.IsEmpty)
                throw new ArgumentException("Frame cannot be empty.", nameof(frame));
            byte[] buffer = frame.ToArray();
            SendPacket(buffer, buffer.Length);
        }

        public void SendPacket(byte[] frame, int length)
        {
            ArgumentNullException.ThrowIfNull(frame);
            if (length <= 0 || length > frame.Length)
                throw new ArgumentOutOfRangeException(nameof(length), $"Packet length must be between 1 and {frame.Length}.");

            IntPtr handle = AcquireHandle();
            if (handle == IntPtr.Zero)
                throw new ObjectDisposedException(nameof(NpcapLiveAdapter));

            try
            {
                int res = NpcapNative.pcap_sendpacket(handle, frame, length);
                if (res != 0)
                {
                    string err = NpcapNative.PtrToStringSafe(NpcapNative.pcap_geterr(handle));
                    throw new NpcapAdapterException($"pcap_sendpacket failed on '{DeviceName}': {err}");
                }
            }
            finally
            {
                ReleaseHandle();
            }
        }

        public PacketReadStatus TryReadNextPacket(out byte[]? packetData)
        {
            packetData = null;
            IntPtr handle = AcquireHandle();
            if (handle == IntPtr.Zero)
                return PacketReadStatus.BreakLoop;

            try
            {
                int res = NpcapNative.pcap_next_ex(handle, out IntPtr hdrPtr, out IntPtr dataPtr);
                if (res == 1 && hdrPtr != IntPtr.Zero && dataPtr != IntPtr.Zero)
                {
                    var hdr = Marshal.PtrToStructure<NpcapNative.PcapPktHdr>(hdrPtr);
                    if (hdr.caplen > 0 && hdr.caplen <= 65535)
                    {
                        byte[] copy = new byte[hdr.caplen];
                        Marshal.Copy(dataPtr, copy, 0, (int)hdr.caplen);
                        packetData = copy;
                        return PacketReadStatus.PacketRead;
                    }
                    return PacketReadStatus.Timeout;
                }

                if (res == 0)
                    return PacketReadStatus.Timeout;
                if (res == -2)
                    return PacketReadStatus.BreakLoop;

                string err = NpcapNative.PtrToStringSafe(NpcapNative.pcap_geterr(handle));
                _logger.Warn("Npcap", $"pcap_next_ex returned {res}: {err}");
                return PacketReadStatus.Error;
            }
            finally
            {
                ReleaseHandle();
            }
        }

        public void BreakLoop()
        {
            lock (_sync)
            {
                if (_handle != IntPtr.Zero)
                {
                    try
                    {
                        NpcapNative.pcap_breakloop(_handle);
                    }
                    catch (Exception ex)
                    {
                        _logger.Debug("Npcap", $"Safe best-effort pcap_breakloop failed: {ex.Message}");
                    }
                }
            }
        }

        public void Dispose()
        {
            IntPtr toClose = IntPtr.Zero;
            lock (_sync)
            {
                if (_disposed)
                    return;
                _disposed = true;

                if (_handle != IntPtr.Zero)
                {
                    try
                    {
                        NpcapNative.pcap_breakloop(_handle);
                    }
                    catch (Exception ex)
                    {
                        _logger.Debug("Npcap", $"Safe best-effort pcap_breakloop during dispose failed: {ex.Message}");
                    }
                }

                DateTime deadline = DateTime.UtcNow.AddSeconds(5);
                while (_activeCalls > 0)
                {
                    TimeSpan remaining = deadline - DateTime.UtcNow;
                    if (remaining <= TimeSpan.Zero)
                    {
                        _logger.Warn("Npcap", $"Timed out waiting for {_activeCalls} in-flight Npcap call(s); deferring pcap_close until calls exit.");
                        return;
                    }
                    Monitor.Wait(_sync, remaining);
                }

                toClose = _handle;
                _handle = IntPtr.Zero;
            }

            if (toClose != IntPtr.Zero)
            {
                CloseNativeHandle(toClose);
            }
        }

        private void CloseNativeHandle(IntPtr handle)
        {
            try
            {
                NpcapNative.pcap_close(handle);
            }
            catch (Exception ex)
            {
                _logger.Warn("Npcap", "Error closing Npcap handle.", ex);
            }
        }
    }
}
