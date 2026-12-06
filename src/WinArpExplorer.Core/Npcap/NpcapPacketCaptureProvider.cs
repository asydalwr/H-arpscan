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
        private IntPtr _handle;
        private readonly IAppLogger _logger;
        private readonly ReaderWriterLockSlim _handleLock = new();
        private int _disposed;

        public string DeviceName { get; }
        public int DataLinkType { get; }

        public NpcapLiveAdapter(IntPtr handle, string deviceName, int dataLinkType, IAppLogger logger)
        {
            _handle = handle;
            DeviceName = deviceName;
            DataLinkType = dataLinkType;
            _logger = logger;
        }

        public void SetBpfFilter(string filterExpression)
        {
            _handleLock.EnterReadLock();
            try
            {
                EnsureNotDisposed();
                var program = new NpcapNative.BpfProgram();
                if (NpcapNative.pcap_compile(_handle, ref program, filterExpression, 1, NpcapNative.PCAP_NETMASK_UNKNOWN) != 0)
                {
                    string err = NpcapNative.PtrToStringSafe(NpcapNative.pcap_geterr(_handle));
                    throw new NpcapAdapterException($"pcap_compile('{filterExpression}') failed: {err}");
                }

                try
                {
                    if (NpcapNative.pcap_setfilter(_handle, ref program) != 0)
                    {
                        string err = NpcapNative.PtrToStringSafe(NpcapNative.pcap_geterr(_handle));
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
                _handleLock.ExitReadLock();
            }
        }

        public void SendPacket(ReadOnlySpan<byte> frame)
        {
            byte[] buffer = frame.ToArray();
            SendPacket(buffer, buffer.Length);
        }

        public void SendPacket(byte[] frame, int length)
        {
            _handleLock.EnterReadLock();
            try
            {
                EnsureNotDisposed();
                int res = NpcapNative.pcap_sendpacket(_handle, frame, length);
                if (res != 0)
                {
                    string err = NpcapNative.PtrToStringSafe(NpcapNative.pcap_geterr(_handle));
                    throw new NpcapAdapterException($"pcap_sendpacket failed on '{DeviceName}': {err}");
                }
            }
            finally
            {
                _handleLock.ExitReadLock();
            }
        }

        public PacketReadStatus TryReadNextPacket(out byte[]? packetData)
        {
            packetData = null;
            if (!_handleLock.TryEnterReadLock(5))
                return PacketReadStatus.Timeout;

            try
            {
                if (Volatile.Read(ref _disposed) != 0 || _handle == IntPtr.Zero)
                    return PacketReadStatus.BreakLoop;

                int res = NpcapNative.pcap_next_ex(_handle, out IntPtr hdrPtr, out IntPtr dataPtr);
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

                string err = NpcapNative.PtrToStringSafe(NpcapNative.pcap_geterr(_handle));
                _logger.Warn("Npcap", $"pcap_next_ex returned {res}: {err}");
                return PacketReadStatus.Error;
            }
            finally
            {
                _handleLock.ExitReadLock();
            }
        }

        public void BreakLoop()
        {
            IntPtr h = _handle;
            if (Volatile.Read(ref _disposed) == 0 && h != IntPtr.Zero)
            {
                try
                {
                    NpcapNative.pcap_breakloop(h);
                }
                catch
                {
                    // Safe best-effort break
                }
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                BreakLoop();
                _handleLock.EnterWriteLock();
                try
                {
                    IntPtr h = Interlocked.Exchange(ref _handle, IntPtr.Zero);
                    if (h != IntPtr.Zero)
                    {
                        try
                        {
                            NpcapNative.pcap_close(h);
                        }
                        catch (Exception ex)
                        {
                            _logger.Warn("Npcap", "Error closing Npcap handle.", ex);
                        }
                    }
                }
                finally
                {
                    _handleLock.ExitWriteLock();
                    _handleLock.Dispose();
                }
            }
        }

        private void EnsureNotDisposed()
        {
            if (Volatile.Read(ref _disposed) != 0 || _handle == IntPtr.Zero)
                throw new ObjectDisposedException(nameof(NpcapLiveAdapter));
        }
    }
}
