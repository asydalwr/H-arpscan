using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using WinArpExplorer.Core.Models;

namespace WinArpExplorer.Core.Networking;

public sealed class TargetCalculationResult
{
    public bool IsSuccess { get; init; }
    public string ErrorCode { get; init; } = string.Empty;
    public string ErrorMessage { get; init; } = string.Empty;
    public IPAddress? NetworkAddress { get; init; }
    public IPAddress? BroadcastAddress { get; init; }
    public int PrefixLength { get; init; }
    public string NormalizedRangeDisplay { get; init; } = string.Empty;
    public IReadOnlyList<IPAddress> Targets { get; init; } = Array.Empty<IPAddress>();
    public bool IsLargeRange { get; init; }
    public bool IsOutsideAdapterSubnet { get; init; }
    public bool IsPublicRange { get; init; }
}

public static class CidrCalculator
{
    public const int DefaultLargeRangeWarningThreshold = 1024;
    public const int DefaultMaxAllowedHosts = 65536;

    public static bool TryParseStrictIPv4(string? text, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(text))
            return false;

        string trimmed = text.Trim();
        string[] parts = trimmed.Split('.');
        if (parts.Length != 4)
            return false;

        Span<byte> bytes = stackalloc byte[4];
        for (int i = 0; i < 4; i++)
        {
            if (parts[i].Length == 0 || parts[i].Length > 3)
                return false;
            if (parts[i].Length > 1 && parts[i][0] == '0')
                return false;
            if (!byte.TryParse(parts[i], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out byte octet))
                return false;
            bytes[i] = octet;
        }

        address = new IPAddress(bytes);
        return address.AddressFamily == AddressFamily.InterNetwork;
    }

    public static uint IpToUInt32(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Only IPv4 addresses are supported.", nameof(ip));

        Span<byte> bytes = stackalloc byte[4];
        ip.TryWriteBytes(bytes, out _);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public static IPAddress UInt32ToIp(uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes);
    }

    public static int SubnetMaskToPrefixLength(IPAddress subnetMask)
    {
        uint mask = IpToUInt32(subnetMask);
        if (mask == 0)
            return 0;

        uint inverted = ~mask;
        if ((inverted & (inverted + 1)) != 0)
            throw new ArgumentException($"Invalid non-contiguous subnet mask: {subnetMask}", nameof(subnetMask));

        int zeros = System.Numerics.BitOperations.TrailingZeroCount(mask);
        return 32 - zeros;
    }

    public static uint PrefixLengthToMaskUInt32(int prefixLength)
    {
        if (prefixLength is < 0 or > 32)
            throw new ArgumentOutOfRangeException(nameof(prefixLength), "Prefix length must be between 0 and 32.");
        return prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
    }

    public static IPAddress PrefixLengthToMask(int prefixLength) => UInt32ToIp(PrefixLengthToMaskUInt32(prefixLength));

    public static IPAddress GetNetworkAddress(IPAddress ip, int prefixLength)
    {
        uint mask = PrefixLengthToMaskUInt32(prefixLength);
        return UInt32ToIp(IpToUInt32(ip) & mask);
    }

    public static IPAddress GetBroadcastAddress(IPAddress ip, int prefixLength)
    {
        uint mask = PrefixLengthToMaskUInt32(prefixLength);
        return UInt32ToIp((IpToUInt32(ip) & mask) | ~mask);
    }

    public static bool IsUsableHostIp(uint ip)
    {
        byte firstOctet = (byte)(ip >> 24);
        if (firstOctet == 0) return false;       // 0.0.0.0/8 "this network"
        if (firstOctet == 127) return false;     // 127.0.0.0/8 loopback
        if (firstOctet >= 224) return false;     // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
        return true;
    }

    public static bool IsPrivateOrLinkLocalIp(uint ip)
    {
        byte a = (byte)(ip >> 24);
        byte b = (byte)((ip >> 16) & 0xFF);

        if (a == 10) return true;                            // 10.0.0.0/8
        if (a == 172 && b >= 16 && b <= 31) return true;     // 172.16.0.0/12
        if (a == 192 && b == 168) return true;               // 192.168.0.0/16
        if (a == 169 && b == 254) return true;               // 169.254.0.0/16 link-local
        if (a == 100 && b >= 64 && b <= 127) return true;    // 100.64.0.0/10 CGNAT
        return false;
    }

    public static TargetCalculationResult CalculateFromCidr(
        string? cidr,
        int largeRangeThreshold = DefaultLargeRangeWarningThreshold,
        int maxAllowedHosts = DefaultMaxAllowedHosts)
    {
        if (maxAllowedHosts <= 0)
        {
            return Fail("INVALID_LIMIT", "Maximum allowed hosts limit must be a positive integer.");
        }

        if (string.IsNullOrWhiteSpace(cidr))
        {
            return Fail("EMPTY_CIDR", "CIDR value cannot be empty.");
        }

        string[] parts = cidr.Trim().Split('/');
        if (parts.Length != 2 ||
            !TryParseStrictIPv4(parts[0], out var ip) ||
            !int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int prefix) ||
            prefix < 0 || prefix > 32)
        {
            return Fail("INVALID_CIDR", $"Invalid CIDR notation: '{cidr}'. Expected format like 192.168.1.0/24.");
        }

        if (prefix < 16)
        {
            return Fail("PREFIX_TOO_BROAD", $"CIDR /{prefix} is too broad for local Layer-2 ARP scanning. Use /16 or smaller.");
        }

        uint mask = PrefixLengthToMaskUInt32(prefix);
        uint ipVal = IpToUInt32(ip);
        uint netVal = ipVal & mask;
        uint bcastVal = netVal | ~mask;

        var networkIp = UInt32ToIp(netVal);
        var broadcastIp = UInt32ToIp(bcastVal);

        ulong rawCount = prefix switch
        {
            32 => 1UL,
            31 => 2UL,
            _ => (ulong)(bcastVal - netVal - 1)
        };

        if (rawCount == 0)
        {
            return Fail("NO_USABLE_HOSTS", $"No usable host addresses in {networkIp}/{prefix}.");
        }

        if (rawCount > (ulong)maxAllowedHosts)
        {
            return Fail("RANGE_EXCEEDS_LIMIT", $"Target range contains {rawCount} hosts, exceeding maximum allowed limit ({maxAllowedHosts}).");
        }

        var targets = new List<IPAddress>((int)rawCount);
        uint start = prefix >= 31 ? netVal : netVal + 1;
        uint end = prefix >= 31 ? bcastVal : bcastVal - 1;

        bool anyPublic = false;
        for (uint cur = start; cur <= end; cur++)
        {
            if (!IsUsableHostIp(cur))
                continue;
            if (!IsPrivateOrLinkLocalIp(cur))
                anyPublic = true;
            targets.Add(UInt32ToIp(cur));
            if (cur == uint.MaxValue) break;
        }

        if (targets.Count == 0)
        {
            return Fail("NO_USABLE_HOSTS", $"Range {networkIp}/{prefix} contains no scannable unicast IPv4 hosts.");
        }

        return new TargetCalculationResult
        {
            IsSuccess = true,
            NetworkAddress = networkIp,
            BroadcastAddress = broadcastIp,
            PrefixLength = prefix,
            NormalizedRangeDisplay = $"{networkIp}/{prefix}",
            Targets = targets,
            IsLargeRange = targets.Count > largeRangeThreshold,
            IsPublicRange = anyPublic
        };
    }

    public static TargetCalculationResult CalculateFromRange(
        string? startIpText,
        string? endIpText,
        int largeRangeThreshold = DefaultLargeRangeWarningThreshold,
        int maxAllowedHosts = DefaultMaxAllowedHosts)
    {
        if (maxAllowedHosts <= 0)
        {
            return Fail("INVALID_LIMIT", "Maximum allowed hosts limit must be a positive integer.");
        }

        if (!TryParseStrictIPv4(startIpText, out var startIp) ||
            !TryParseStrictIPv4(endIpText, out var endIp))
        {
            return Fail("INVALID_RANGE", "Start and end IPv4 addresses must be valid dotted-quad IPv4 addresses.");
        }

        uint start = IpToUInt32(startIp);
        uint end = IpToUInt32(endIp);
        if (end < start)
        {
            return Fail("INVALID_RANGE_ORDER", "End IP address must be greater than or equal to Start IP address.");
        }

        ulong count = (ulong)(end - start) + 1UL;
        if (count > (ulong)maxAllowedHosts)
        {
            return Fail("RANGE_EXCEEDS_LIMIT", $"Target range contains {count} addresses, exceeding maximum allowed limit ({maxAllowedHosts}).");
        }

        var targets = new List<IPAddress>((int)count);
        bool anyPublic = false;
        for (uint cur = start; cur <= end; cur++)
        {
            if (!IsUsableHostIp(cur))
                continue;
            if (!IsPrivateOrLinkLocalIp(cur))
                anyPublic = true;
            targets.Add(UInt32ToIp(cur));
            if (cur == uint.MaxValue) break;
        }

        if (targets.Count == 0)
        {
            return Fail("NO_USABLE_HOSTS", "Specified range contains no scannable unicast IPv4 addresses.");
        }

        return new TargetCalculationResult
        {
            IsSuccess = true,
            PrefixLength = -1,
            NormalizedRangeDisplay = $"{startIp}-{endIp}",
            Targets = targets,
            IsLargeRange = targets.Count > largeRangeThreshold,
            IsPublicRange = anyPublic
        };
    }

    public static TargetCalculationResult CalculateFromSingleIp(string? ipText)
    {
        if (!TryParseStrictIPv4(ipText, out var ip))
        {
            return Fail("INVALID_IP", $"Invalid IPv4 address: '{ipText}'.");
        }

        uint val = IpToUInt32(ip);
        if (!IsUsableHostIp(val))
        {
            return Fail("UNUSABLE_IP", $"Address {ip} is loopback, multicast, unspecified, or reserved and cannot be ARP-scanned.");
        }

        return new TargetCalculationResult
        {
            IsSuccess = true,
            NetworkAddress = ip,
            BroadcastAddress = ip,
            PrefixLength = 32,
            NormalizedRangeDisplay = $"{ip}/32",
            Targets = new[] { ip },
            IsLargeRange = false,
            IsPublicRange = !IsPrivateOrLinkLocalIp(val)
        };
    }

    public static TargetCalculationResult BuildTargetsForConfiguration(
        ScanConfiguration config,
        int largeRangeThreshold = DefaultLargeRangeWarningThreshold,
        int maxAllowedHosts = DefaultMaxAllowedHosts)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(config.Adapter);

        TargetCalculationResult result = config.ScopeMode switch
        {
            ScanScopeMode.AutoLocalSubnet => BuildAutoSubnet(config.Adapter, largeRangeThreshold, maxAllowedHosts),
            ScanScopeMode.ManualCidr => CalculateFromCidr(config.ManualCidr, largeRangeThreshold, maxAllowedHosts),
            ScanScopeMode.IpRange => CalculateFromRange(config.RangeStartIp, config.RangeEndIp, largeRangeThreshold, maxAllowedHosts),
            ScanScopeMode.SingleIp => CalculateFromSingleIp(config.ManualCidr),
            _ => Fail("UNKNOWN_SCOPE", "Unsupported scan scope mode.")
        };

        if (!result.IsSuccess)
            return result;

        bool outsideSubnet = false;
        if (config.Adapter.IPv4Address is not null && config.Adapter.SubnetMask is not null)
        {
            uint localIp = IpToUInt32(config.Adapter.IPv4Address);
            uint localMask = IpToUInt32(config.Adapter.SubnetMask);
            uint localNet = localIp & localMask;

            foreach (var target in result.Targets)
            {
                if ((IpToUInt32(target) & localMask) != localNet)
                {
                    outsideSubnet = true;
                    break;
                }
            }
        }
        else
        {
            outsideSubnet = true;
        }

        // Never allow non-private internet scanning outside the adapter's directly connected subnet.
        if (result.IsPublicRange && outsideSubnet)
        {
            return new TargetCalculationResult
            {
                IsSuccess = false,
                ErrorCode = "PUBLIC_INTERNET_BLOCKED",
                ErrorMessage = "Scanning public internet ranges outside the adapter's directly connected subnet is disallowed.",
                NetworkAddress = result.NetworkAddress,
                BroadcastAddress = result.BroadcastAddress,
                PrefixLength = result.PrefixLength,
                NormalizedRangeDisplay = result.NormalizedRangeDisplay,
                Targets = Array.Empty<IPAddress>(),
                IsLargeRange = result.IsLargeRange,
                IsOutsideAdapterSubnet = true,
                IsPublicRange = true
            };
        }

        if ((outsideSubnet || result.IsPublicRange) &&
            config.ScopeMode != ScanScopeMode.AutoLocalSubnet &&
            !config.AllowOutOfSubnetWithConfirmation)
        {
            return new TargetCalculationResult
            {
                IsSuccess = false,
                ErrorCode = "OUT_OF_SUBNET_REQUIRES_CONFIRMATION",
                ErrorMessage = result.IsPublicRange
                    ? "Public IPv4 scanning is blocked by default. Only directly connected local authorized subnets are permitted."
                    : $"Target range {result.NormalizedRangeDisplay} is outside the selected adapter's connected subnet ({config.Adapter.CidrDisplay}). Explicit confirmation is required.",
                NetworkAddress = result.NetworkAddress,
                BroadcastAddress = result.BroadcastAddress,
                PrefixLength = result.PrefixLength,
                NormalizedRangeDisplay = result.NormalizedRangeDisplay,
                Targets = Array.Empty<IPAddress>(),
                IsLargeRange = result.IsLargeRange,
                IsOutsideAdapterSubnet = outsideSubnet,
                IsPublicRange = result.IsPublicRange
            };
        }

        return new TargetCalculationResult
        {
            IsSuccess = true,
            NetworkAddress = result.NetworkAddress,
            BroadcastAddress = result.BroadcastAddress,
            PrefixLength = result.PrefixLength,
            NormalizedRangeDisplay = result.NormalizedRangeDisplay,
            Targets = result.Targets,
            IsLargeRange = result.IsLargeRange,
            IsOutsideAdapterSubnet = outsideSubnet,
            IsPublicRange = result.IsPublicRange
        };
    }

    private static TargetCalculationResult BuildAutoSubnet(
        NetworkAdapterInfo adapter,
        int largeRangeThreshold,
        int maxAllowedHosts)
    {
        if (adapter.IPv4Address is null || adapter.SubnetMask is null)
        {
            return Fail("NO_ADAPTER_IPV4", $"Adapter '{adapter.Name}' does not have an IPv4 address and subnet mask.");
        }

        int prefix;
        try
        {
            prefix = SubnetMaskToPrefixLength(adapter.SubnetMask);
        }
        catch (ArgumentException ex)
        {
            return Fail("INVALID_SUBNET_MASK", ex.Message);
        }

        var net = GetNetworkAddress(adapter.IPv4Address, prefix);
        return CalculateFromCidr($"{net}/{prefix}", largeRangeThreshold, maxAllowedHosts);
    }

    private static TargetCalculationResult Fail(string code, string message) => new()
    {
        IsSuccess = false,
        ErrorCode = code,
        ErrorMessage = message
    };
}
