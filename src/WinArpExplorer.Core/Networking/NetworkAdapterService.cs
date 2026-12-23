using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;
using WinArpExplorer.Core.Npcap;
using WinArpExplorer.Core.Oui;

namespace WinArpExplorer.Core.Networking;

public sealed class NetworkAdapterService
{
    private readonly IPacketCaptureProvider _captureProvider;
    private readonly OuiLookupService _ouiLookup;
    private readonly IAppLogger _logger;

    public NetworkAdapterService(
        IPacketCaptureProvider captureProvider,
        OuiLookupService ouiLookup,
        IAppLogger? logger = null)
    {
        _captureProvider = captureProvider;
        _ouiLookup = ouiLookup;
        _logger = logger ?? NullAppLogger.Instance;
    }

    /// <summary>
    /// Computes a deterministic signature of an adapter's L3 binding so network changes
    /// (new Wi-Fi network, DHCP renewal, gateway shift, or interface switch) can be detected without flapping.
    /// </summary>
    public static string BuildNetworkSignature(NetworkAdapterInfo? adapter)
    {
        if (adapter is null)
            return "NONE";

        return $"{adapter.Id}|{adapter.IPv4Display}|{adapter.SubnetMaskDisplay}|{adapter.GatewayDisplay}|{adapter.MacAddress}|{adapter.OperationalStatus}";
    }

    public static bool HasNetworkBindingChanged(NetworkAdapterInfo? previous, NetworkAdapterInfo? current)
        => !string.Equals(BuildNetworkSignature(previous), BuildNetworkSignature(current), StringComparison.OrdinalIgnoreCase);

    public IReadOnlyList<NetworkAdapterInfo> DiscoverAdapters(out string? npcapWarning)
    {
        npcapWarning = null;
        IReadOnlyList<NpcapDeviceInfo> npcapDevices = Array.Empty<NpcapDeviceInfo>();

        try
        {
            if (_captureProvider.IsAvailable(out string? loadErr))
            {
                npcapDevices = _captureProvider.ListDevices();
            }
            else
            {
                npcapWarning = loadErr;
            }
        }
        catch (Exception ex)
        {
            npcapWarning = ex.Message;
            _logger.Warn("Adapters", "Unable to enumerate Npcap devices while discovering Windows adapters.", ex);
        }

        NetworkInterface[] systemInterfaces = NetworkInterface.GetAllNetworkInterfaces();
        var result = new List<NetworkAdapterInfo>(systemInterfaces.Length);

        foreach (NetworkInterface nic in systemInterfaces)
        {
            if (IsWindowsFilterPseudoInterface(nic))
                continue;

            IPInterfaceProperties ipProps;
            try
            {
                ipProps = nic.GetIPProperties();
            }
            catch (Exception ex)
            {
                _logger.Debug("Adapters", $"Skipping IP properties for '{nic.Name}': {ex.Message}");
                continue;
            }

            UnicastIPAddressInformation? ipv4Info = ipProps.UnicastAddresses
                .Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.Any.Equals(u.Address))
                .OrderByDescending(u => !IsApipa(u.Address))
                .FirstOrDefault();

            IPAddress? ipv4 = ipv4Info?.Address;
            IPAddress? mask = ipv4Info?.IPv4Mask;
            IPAddress? gateway = ipProps.GatewayAddresses
                .Select(g => g.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.Any.Equals(a));

            byte[] macBytes = Array.Empty<byte>();
            string macFormatted = string.Empty;
            try
            {
                PhysicalAddress phys = nic.GetPhysicalAddress();
                byte[] raw = phys.GetAddressBytes();
                if (raw.Length == 6)
                {
                    macBytes = raw;
                    macFormatted = ArpPacketCodec.FormatMac(raw);
                }
            }
            catch (Exception ex)
            {
                _logger.Debug("Adapters", $"Unable to read MAC for '{nic.Name}': {ex.Message}");
            }

            AdapterConnectionType connType = ClassifyConnectionType(nic);
            string manufacturer = ResolveAdapterManufacturer(nic.Description, macFormatted);
            NpcapDeviceInfo? matchedNpcap = MatchNpcapDevice(nic.Id, nic.Description, npcapDevices);

            (bool suitable, string reasonCode, string reason) = EvaluateSuitability(
                nic, connType, macBytes, ipv4, mask, matchedNpcap, npcapWarning);

            result.Add(new NetworkAdapterInfo
            {
                Id = nic.Id,
                Name = nic.Name,
                Description = nic.Description,
                Manufacturer = manufacturer,
                MacAddress = string.IsNullOrEmpty(macFormatted) ? "-" : macFormatted,
                MacBytes = macBytes,
                IPv4Address = ipv4,
                SubnetMask = mask,
                GatewayAddress = gateway,
                OperationalStatus = nic.OperationalStatus,
                SpeedBps = nic.Speed > 0 ? nic.Speed : 0,
                ConnectionType = connType,
                NpcapDeviceName = matchedNpcap?.Name,
                NpcapDeviceDescription = matchedNpcap?.Description,
                NpcapFlags = matchedNpcap?.Flags ?? 0,
                IsSuitableForArpScan = suitable,
                UnsuitabilityReasonCode = reasonCode,
                UnsuitabilityReason = reason
            });
        }

        return result
            .OrderByDescending(a => a.IsSuitableForArpScan)
            .ThenByDescending(a => a.GatewayAddress is not null)
            .ThenByDescending(a => a.ConnectionType is AdapterConnectionType.Ethernet or AdapterConnectionType.WiFi)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static NpcapDeviceInfo? MatchNpcapDevice(
        string nicId,
        string nicDescription,
        IReadOnlyList<NpcapDeviceInfo> npcapDevices)
    {
        if (npcapDevices.Count == 0)
            return null;

        if (!string.IsNullOrWhiteSpace(nicId))
        {
            string normalizedId = nicId.Trim();
            var exactGuid = npcapDevices.FirstOrDefault(d =>
                d.Name.EndsWith(normalizedId, StringComparison.OrdinalIgnoreCase) ||
                d.Name.Equals(@"\Device\NPF_" + normalizedId, StringComparison.OrdinalIgnoreCase));
            if (exactGuid is not null)
                return exactGuid;

            var byGuid = npcapDevices.FirstOrDefault(d =>
                d.Name.Contains(normalizedId, StringComparison.OrdinalIgnoreCase));
            if (byGuid is not null)
                return byGuid;
        }

        if (!string.IsNullOrWhiteSpace(nicDescription))
        {
            string normalizedDesc = nicDescription.Trim();
            var exactDesc = npcapDevices.FirstOrDefault(d =>
                string.Equals(d.Description?.Trim(), normalizedDesc, StringComparison.OrdinalIgnoreCase));
            if (exactDesc is not null)
                return exactDesc;
        }

        return null;
    }

    private static AdapterConnectionType ClassifyConnectionType(NetworkInterface nic)
    {
        if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            return AdapterConnectionType.Loopback;

        string combined = $"{nic.Name} {nic.Description}";
        if (ContainsAny(combined, "Bluetooth"))
            return AdapterConnectionType.Bluetooth;

        if (ContainsAny(combined, "Tailscale", "WireGuard", "OpenVPN", "TAP-Windows", "Wintun", "AnyConnect", "Fortinet", "VPN", "Tunnel") ||
            nic.NetworkInterfaceType is NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp)
            return AdapterConnectionType.Vpn;

        if (ContainsAny(combined, "Hyper-V", "vEthernet", "VMware", "VirtualBox", "VMnet", "Virtual"))
            return AdapterConnectionType.Virtual;

        if (nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ||
            ContainsAny(combined, "Wi-Fi", "Wireless", "802.11", "WLAN"))
            return AdapterConnectionType.WiFi;

        if (nic.NetworkInterfaceType is NetworkInterfaceType.Ethernet
            or NetworkInterfaceType.GigabitEthernet
            or NetworkInterfaceType.FastEthernetT
            or NetworkInterfaceType.FastEthernetFx)
            return AdapterConnectionType.Ethernet;

        return AdapterConnectionType.Other;
    }

    private string ResolveAdapterManufacturer(string description, string mac)
    {
        if (!string.IsNullOrWhiteSpace(mac))
        {
            string vendor = _ouiLookup.LookupVendor(mac);
            if (!vendor.StartsWith("Unknown", StringComparison.OrdinalIgnoreCase))
                return vendor;
        }

        if (ContainsAny(description, "Intel")) return "Intel Corporation";
        if (ContainsAny(description, "Realtek")) return "Realtek Semiconductor Corp.";
        if (ContainsAny(description, "Broadcom")) return "Broadcom Inc.";
        if (ContainsAny(description, "Qualcomm", "Atheros")) return "Qualcomm Atheros";
        if (ContainsAny(description, "MediaTek")) return "MediaTek Inc.";
        if (ContainsAny(description, "Hyper-V", "Microsoft")) return "Microsoft Corporation";
        if (ContainsAny(description, "VMware")) return "VMware Inc.";
        if (ContainsAny(description, "VirtualBox")) return "Oracle VirtualBox";
        if (ContainsAny(description, "Tailscale")) return "Tailscale Inc.";
        if (ContainsAny(description, "TAP-Windows", "OpenVPN")) return "OpenVPN Inc.";
        return "Unknown";
    }

    private static (bool Suitable, string Code, string Reason) EvaluateSuitability(
        NetworkInterface nic,
        AdapterConnectionType connType,
        byte[] macBytes,
        IPAddress? ipv4,
        IPAddress? mask,
        NpcapDeviceInfo? npcapMatch,
        string? npcapWarning)
    {
        if (connType == AdapterConnectionType.Loopback)
            return (false, "LOOPBACK", "Loopback interface does not use physical Ethernet ARP.");

        if (connType == AdapterConnectionType.Bluetooth)
            return (false, "BLUETOOTH", "Bluetooth PAN adapters are excluded from LAN ARP scanning.");

        if (connType == AdapterConnectionType.Vpn)
            return (false, "VPN_TUNNEL", "Layer-3 VPN/Tunnel adapters do not transmit Layer-2 Ethernet ARP frames.");

        if (nic.OperationalStatus != OperationalStatus.Up)
            return (false, "DISCONNECTED", $"Adapter link is '{nic.OperationalStatus}' (must be Up).");

        if (macBytes.Length != 6)
            return (false, "NO_MAC", "Adapter does not expose a 6-byte Ethernet MAC address.");

        if (ipv4 is null || mask is null)
            return (false, "NO_IPV4", "Adapter has no active IPv4 address or subnet mask.");

        if (npcapMatch is null)
        {
            string reason = string.IsNullOrWhiteSpace(npcapWarning)
                ? "No matching Npcap capture device found for this Windows interface."
                : $"Npcap unavailable or missing device match: {npcapWarning}";
            return (false, "NO_NPCAP_MATCH", reason);
        }

        if (IsApipa(ipv4))
            return (true, "APIPA_WARNING", "Ready (Note: IPv4 is APIPA 169.254.x.x; no DHCP lease).");

        return (true, "READY", "Ready for Ethernet ARP scanning.");
    }

    private static bool IsApipa(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return b.Length == 4 && b[0] == 169 && b[1] == 254;
    }

    private static bool IsWindowsFilterPseudoInterface(NetworkInterface nic)
    {
        string name = nic.Name ?? string.Empty;
        string desc = nic.Description ?? string.Empty;
        return ContainsAny(name,
                   "-Npcap Packet Driver",
                   "-QoS Packet Scheduler",
                   "-WFP 802.3",
                   "-WFP Native",
                   "-Native WiFi Filter",
                   "-Virtual WiFi Filter") ||
               ContainsAny(desc,
                   "-Npcap Packet Driver",
                   "-QoS Packet Scheduler",
                   "-WFP 802.3",
                   "-WFP Native",
                   "-Native WiFi Filter",
                   "-Virtual WiFi Filter",
                   "-Hyper-V Virtual Switch Extension Filter",
                   "-Virtual Filtering Platform VMSwitch Extension",
                   "WAN Miniport",
                   "Microsoft Kernel Debug");
    }

    private static bool ContainsAny(string text, params string[] needles)
    {
        foreach (string n in needles)
        {
            if (text.Contains(n, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}
