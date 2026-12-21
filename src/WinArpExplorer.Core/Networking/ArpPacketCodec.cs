using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using WinArpExplorer.Core.Models;

namespace WinArpExplorer.Core.Networking;

public static class ArpPacketCodec
{
    public const int EthernetHeaderLength = 14;
    public const int ArpPayloadLength = 28;
    public const int TotalArpFrameLength = 42;
    public const int MinimumEthernetFrameLength = 60;

    public const ushort EtherTypeArp = 0x0806;
    public const ushort EtherTypeVlan = 0x8100;
    public const ushort HardwareTypeEthernet = 1;
    public const ushort ProtocolTypeIPv4 = 0x0800;
    public const byte HardwareAddressLength = 6;
    public const byte ProtocolAddressLength = 4;
    public const ushort OperationRequest = 1;
    public const ushort OperationReply = 2;

    private static readonly byte[] BroadcastMac = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    private static readonly byte[] ZeroMac = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

    public static byte[] BuildArpRequestFrame(
        ReadOnlySpan<byte> senderMac,
        IPAddress senderIp,
        IPAddress targetIp,
        bool padTo60Bytes = true)
    {
        int length = padTo60Bytes ? MinimumEthernetFrameLength : TotalArpFrameLength;
        byte[] buffer = new byte[length];
        WriteArpRequestFrame(buffer, senderMac, senderIp, targetIp);
        return buffer;
    }

    public static void WriteArpRequestFrame(
        Span<byte> buffer,
        ReadOnlySpan<byte> senderMac,
        IPAddress senderIp,
        IPAddress targetIp)
    {
        if (buffer.Length < TotalArpFrameLength)
            throw new ArgumentException($"Destination buffer must be at least {TotalArpFrameLength} bytes.", nameof(buffer));
        if (senderMac.Length != 6)
            throw new ArgumentException("Sender MAC must be exactly 6 bytes.", nameof(senderMac));
        if (senderIp.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Sender IP must be IPv4.", nameof(senderIp));
        if (targetIp.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Target IP must be IPv4.", nameof(targetIp));

        buffer.Clear();

        // Ethernet Header (14 bytes)
        BroadcastMac.CopyTo(buffer.Slice(0, 6));
        senderMac.CopyTo(buffer.Slice(6, 6));
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(12, 2), EtherTypeArp);

        // ARP Payload (28 bytes)
        Span<byte> arp = buffer.Slice(EthernetHeaderLength, ArpPayloadLength);
        BinaryPrimitives.WriteUInt16BigEndian(arp.Slice(0, 2), HardwareTypeEthernet);
        BinaryPrimitives.WriteUInt16BigEndian(arp.Slice(2, 2), ProtocolTypeIPv4);
        arp[4] = HardwareAddressLength;
        arp[5] = ProtocolAddressLength;
        BinaryPrimitives.WriteUInt16BigEndian(arp.Slice(6, 2), OperationRequest);

        senderMac.CopyTo(arp.Slice(8, 6));
        senderIp.TryWriteBytes(arp.Slice(14, 4), out _);
        ZeroMac.CopyTo(arp.Slice(18, 6));
        targetIp.TryWriteBytes(arp.Slice(24, 4), out _);
    }

    public static void UpdateArpRequestTargetIp(Span<byte> frameBuffer, IPAddress targetIp)
    {
        if (frameBuffer.Length < TotalArpFrameLength)
            throw new ArgumentException($"Frame buffer must be at least {TotalArpFrameLength} bytes.", nameof(frameBuffer));
        ArgumentNullException.ThrowIfNull(targetIp);
        if (targetIp.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Target IP must be IPv4.", nameof(targetIp));
        if (!targetIp.TryWriteBytes(frameBuffer.Slice(EthernetHeaderLength + 24, 4), out int written) || written != 4)
            throw new ArgumentException("Failed writing IPv4 target address bytes.", nameof(targetIp));
    }

    public static bool TryParseArpFrame(ReadOnlySpan<byte> frameBytes, out ArpFrame? frame)
    {
        frame = null;
        if (frameBytes.Length < TotalArpFrameLength)
            return false;

        int ethTypeOffset = 12;
        ushort etherType = BinaryPrimitives.ReadUInt16BigEndian(frameBytes.Slice(ethTypeOffset, 2));
        int arpOffset = EthernetHeaderLength;

        // Support up to 2 VLAN tags (802.1Q 0x8100 and 802.1ad QinQ 0x88A8)
        int vlanTags = 0;
        while ((etherType == EtherTypeVlan || etherType == 0x88A8) && vlanTags < 2)
        {
            vlanTags++;
            ethTypeOffset += 4;
            arpOffset += 4;
            if (frameBytes.Length < arpOffset + ArpPayloadLength)
                return false;
            etherType = BinaryPrimitives.ReadUInt16BigEndian(frameBytes.Slice(ethTypeOffset, 2));
        }

        if (etherType != EtherTypeArp)
            return false;

        ReadOnlySpan<byte> arp = frameBytes.Slice(arpOffset, ArpPayloadLength);
        ushort htype = BinaryPrimitives.ReadUInt16BigEndian(arp.Slice(0, 2));
        ushort ptype = BinaryPrimitives.ReadUInt16BigEndian(arp.Slice(2, 2));
        byte hlen = arp[4];
        byte plen = arp[5];
        ushort op = BinaryPrimitives.ReadUInt16BigEndian(arp.Slice(6, 2));

        if (htype != HardwareTypeEthernet ||
            ptype != ProtocolTypeIPv4 ||
            hlen != HardwareAddressLength ||
            plen != ProtocolAddressLength)
        {
            return false;
        }

        if (op != OperationRequest && op != OperationReply)
            return false;

        frame = new ArpFrame
        {
            DestinationMac = frameBytes.Slice(0, 6).ToArray(),
            SourceMac = frameBytes.Slice(6, 6).ToArray(),
            EtherType = etherType,
            HardwareType = htype,
            ProtocolType = ptype,
            HardwareAddressLength = hlen,
            ProtocolAddressLength = plen,
            Operation = op,
            SenderMac = arp.Slice(8, 6).ToArray(),
            SenderIp = new IPAddress(arp.Slice(14, 4)),
            TargetMac = arp.Slice(18, 6).ToArray(),
            TargetIp = new IPAddress(arp.Slice(24, 4))
        };

        return true;
    }

    public static string FormatMac(ReadOnlySpan<byte> mac)
    {
        if (mac.Length != 6)
            return string.Empty;

        const string hex = "0123456789ABCDEF";
        Span<char> chars = stackalloc char[17];
        for (int i = 0; i < 6; i++)
        {
            int pos = i * 3;
            byte b = mac[i];
            chars[pos] = hex[b >> 4];
            chars[pos + 1] = hex[b & 0x0F];
            if (i < 5) chars[pos + 2] = ':';
        }
        return new string(chars);
    }

    public static bool TryParseMac(string? macString, out byte[] macBytes)
    {
        macBytes = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(macString))
            return false;

        string s = macString.Trim();
        Span<char> cleaned = stackalloc char[12];
        if (s.Length == 12)
        {
            s.AsSpan().CopyTo(cleaned);
        }
        else if (s.Length == 17 && (s[2] == ':' || s[2] == '-'))
        {
            char sep = s[2];
            if (s[5] != sep || s[8] != sep || s[11] != sep || s[14] != sep)
                return false;
            for (int i = 0; i < 6; i++)
            {
                cleaned[i * 2] = s[i * 3];
                cleaned[i * 2 + 1] = s[i * 3 + 1];
            }
        }
        else if (s.Length == 14 && s[4] == '.' && s[9] == '.')
        {
            s.AsSpan(0, 4).CopyTo(cleaned.Slice(0, 4));
            s.AsSpan(5, 4).CopyTo(cleaned.Slice(4, 4));
            s.AsSpan(10, 4).CopyTo(cleaned.Slice(8, 4));
        }
        else
        {
            return false;
        }

        byte[] result = new byte[6];
        for (int i = 0; i < 6; i++)
        {
            if (!IsHexChar(cleaned[i * 2]) || !IsHexChar(cleaned[i * 2 + 1]))
                return false;
            result[i] = byte.Parse(cleaned.Slice(i * 2, 2), System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture);
        }

        macBytes = result;
        return true;
    }

    private static bool IsHexChar(char c)
        => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
