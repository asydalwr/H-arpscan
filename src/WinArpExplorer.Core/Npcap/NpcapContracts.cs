namespace WinArpExplorer.Core.Npcap;

public sealed class NpcapDeviceInfo
{
    public required string Name { get; init; }
    public string Description { get; init; } = string.Empty;
    public uint Flags { get; init; }
    public bool IsLoopback => (Flags & 0x00000001u) != 0;
    public bool IsUp => (Flags & 0x00000002u) != 0;
    public bool IsRunning => (Flags & 0x00000004u) != 0;
    public bool IsWireless => (Flags & 0x00000008u) != 0;
}

public enum PacketReadStatus
{
    PacketRead = 1,
    Timeout = 0,
    Error = -1,
    BreakLoop = -2
}

public interface IPacketCaptureAdapter : IDisposable
{
    string DeviceName { get; }
    int DataLinkType { get; }
    bool IsEthernetDataLink => DataLinkType == 1; // DLT_EN10MB
    void SetBpfFilter(string filterExpression);
    void SendPacket(ReadOnlySpan<byte> frame);
    void SendPacket(byte[] frame, int length) => SendPacket(frame.AsSpan(0, length));
    PacketReadStatus TryReadNextPacket(out byte[]? packetData);
    void BreakLoop();
}

public interface IPacketCaptureProvider
{
    bool IsAvailable(out string? errorMessage);
    IReadOnlyList<NpcapDeviceInfo> ListDevices();
    IPacketCaptureAdapter OpenLive(string deviceName, int snapLength = 65535, bool promiscuous = true, int readTimeoutMs = 50);
}

public sealed class NpcapUnavailableException : Exception
{
    public NpcapUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
}

public sealed class NpcapAccessDeniedException : Exception
{
    public NpcapAccessDeniedException(string message, Exception? inner = null) : base(message, inner) { }
}

public sealed class NpcapAdapterException : Exception
{
    public NpcapAdapterException(string message, Exception? inner = null) : base(message, inner) { }
}
