using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using Microsoft.Win32;
using WinArpExplorer.Core.Logging;
using WinArpExplorer.Core.Models;
using WinArpExplorer.Core.Npcap;

namespace WinArpExplorer.Core.Networking;

/// <summary>
/// Self-contained C# MAC address manager (macchanger-style) for Windows Wi-Fi/Ethernet adapters.
/// Uses the standard NDIS <c>NetworkAddress</c> registry key matched strictly by <c>NetCfgInstanceId</c> GUID
/// and restarts the interface via <c>netsh.exe</c> with <see cref="ProcessStartInfo.ArgumentList"/> (zero PowerShell/shell).
/// </summary>
public sealed class MacChangerService
{
    private const string NetClassRegistryPath = @"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";
    public const string ApplyMacArgFlag = "--apply-mac";
    public const string RestoreMacArgFlag = "--restore-mac";

    private readonly IAppLogger _logger;

    public MacChangerService(IAppLogger? logger = null)
    {
        _logger = logger ?? NullAppLogger.Instance;
    }

    public static bool TryNormalizeTargetMac(
        string? input,
        out byte[] macBytes,
        out string hex12NoSep,
        out string colonFormatted,
        out string? error)
    {
        macBytes = Array.Empty<byte>();
        hex12NoSep = string.Empty;
        colonFormatted = string.Empty;
        error = null;

        if (!ArpPacketCodec.TryParseMac(input, out byte[] parsed) || parsed.Length != 6)
        {
            error = "Invalid MAC address format.";
            return false;
        }

        if ((parsed[0] | parsed[1] | parsed[2] | parsed[3] | parsed[4] | parsed[5]) == 0)
        {
            error = "All-zero MAC address (00:00:00:00:00:00) cannot be assigned.";
            return false;
        }

        // I/G bit (LSB of first octet) must be 0 (unicast); rejects broadcast FF:FF:FF:FF:FF:FF and multicast.
        if ((parsed[0] & 0x01) != 0)
        {
            error = "Broadcast or multicast MAC address cannot be assigned to a network adapter.";
            return false;
        }

        macBytes = parsed;
        colonFormatted = ArpPacketCodec.FormatMac(parsed);
        hex12NoSep = Convert.ToHexString(parsed);
        return true;
    }

    public static bool IsLocallyAdministeredUnicast(ReadOnlySpan<byte> macBytes)
        => macBytes.Length == 6 && (macBytes[0] & 0x03) == 0x02;

    public static byte[] ToLocallyAdministeredUnicast(ReadOnlySpan<byte> macBytes)
    {
        if (macBytes.Length != 6)
            throw new ArgumentException("MAC address must be exactly 6 bytes.", nameof(macBytes));

        byte[] adjusted = macBytes.ToArray();
        adjusted[0] = (byte)((adjusted[0] & 0xFE) | 0x02);
        // Guard against impossible 00:00:00:00:00:00 (already prevented by 0x02 above).
        return adjusted;
    }

    public static string GenerateRandomLocallyAdministeredMac()
    {
        byte[] bytes = new byte[6];
        RandomNumberGenerator.Fill(bytes);
        bytes[0] = (byte)((bytes[0] & 0xFE) | 0x02);
        return ArpPacketCodec.FormatMac(bytes);
    }

    public static NetworkAdapterInfo? SelectTargetWiFiAdapter(
        IReadOnlyList<NetworkAdapterInfo> adapters,
        NetworkAdapterInfo? preferred = null)
    {
        if (preferred is not null && preferred.ConnectionType == AdapterConnectionType.WiFi)
            return preferred;

        return adapters.FirstOrDefault(a => a.ConnectionType == AdapterConnectionType.WiFi && a.OperationalStatus == OperationalStatus.Up)
               ?? adapters.FirstOrDefault(a => a.ConnectionType == AdapterConnectionType.WiFi)
               ?? (preferred is { IsSuitableForArpScan: true } ? preferred : null)
               ?? adapters.FirstOrDefault(a => a.IsSuitableForArpScan);
    }

    public static bool TryBuildSafeApplyMacArgs(string adapterId, string macInput, out string arguments)
    {
        arguments = string.Empty;
        if (!Guid.TryParse(adapterId, out Guid guid))
            return false;
        if (!TryNormalizeTargetMac(macInput, out _, out string hex12, out _, out _))
            return false;

        arguments = $"{ApplyMacArgFlag} {guid:B} {hex12}";
        return true;
    }

    public static bool TryBuildSafeRestoreMacArgs(string adapterId, out string arguments)
    {
        arguments = string.Empty;
        if (!Guid.TryParse(adapterId, out Guid guid))
            return false;

        arguments = $"{RestoreMacArgFlag} {guid:B}";
        return true;
    }

    public static bool TryParseStartupMacAction(
        string[] args,
        out string adapterGuid,
        out string macHex12,
        out bool restoreOriginal)
    {
        adapterGuid = string.Empty;
        macHex12 = string.Empty;
        restoreOriginal = false;

        if (args.Length == 3 && string.Equals(args[0], ApplyMacArgFlag, StringComparison.OrdinalIgnoreCase))
        {
            if (!Guid.TryParse(args[1], out Guid guid))
                return false;
            if (args[2].Length != 12 || !TryNormalizeTargetMac(args[2], out _, out string hex12, out _, out _))
                return false;

            adapterGuid = guid.ToString("B").ToUpperInvariant();
            macHex12 = hex12;
            return true;
        }

        if (args.Length == 2 && string.Equals(args[0], RestoreMacArgFlag, StringComparison.OrdinalIgnoreCase))
        {
            if (!Guid.TryParse(args[1], out Guid guid))
                return false;

            adapterGuid = guid.ToString("B").ToUpperInvariant();
            restoreOriginal = true;
            return true;
        }

        return false;
    }

    public MacChangeResult ApplyMacAddress(NetworkAdapterInfo adapter, string targetMac)
    {
        ArgumentNullException.ThrowIfNull(adapter);

        if (!TryNormalizeTargetMac(targetMac, out byte[] targetBytes, out string hex12, out string formatted, out string? err))
        {
            return new MacChangeResult
            {
                Status = MacChangeStatus.InvalidInput,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                RequestedMac = targetMac,
                Message = err ?? "Invalid MAC address."
            };
        }

        if (!OperatingSystem.IsWindows())
        {
            return new MacChangeResult
            {
                Status = MacChangeStatus.UnsupportedPlatform,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                RequestedMac = formatted,
                Message = "Changing network adapter MAC addresses is only supported on Windows."
            };
        }

        if (!NpcapDiagnosticsService.IsCurrentProcessAdministrator())
        {
            return new MacChangeResult
            {
                Status = MacChangeStatus.ElevationRequired,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                RequestedMac = formatted,
                Message = "Administrator privileges are required to modify the network adapter MAC address."
            };
        }

        if (!Guid.TryParse(adapter.Id, out Guid targetGuid))
        {
            return new MacChangeResult
            {
                Status = MacChangeStatus.AdapterNotFound,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                RequestedMac = formatted,
                Message = $"Adapter ID '{adapter.Id}' is not a valid GUID."
            };
        }

        string laaSuggestion = ArpPacketCodec.FormatMac(ToLocallyAdministeredUnicast(targetBytes));

        try
        {
            bool written = WriteNetworkAddressRegistryValue(targetGuid, hex12, deleteValue: false);
            if (!written)
            {
                return new MacChangeResult
                {
                    Status = MacChangeStatus.AdapterNotFound,
                    AdapterId = adapter.Id,
                    AdapterName = adapter.Name,
                    RequestedMac = formatted,
                    SuggestedLaaMac = laaSuggestion,
                    Message = $"Registry entry for adapter '{adapter.Name}' ({targetGuid:B}) was not found."
                };
            }

            _logger.Info("MacChanger", $"Set NetworkAddress={hex12} for '{adapter.Name}' ({targetGuid:B}). Restarting interface...");
            RestartWindowsInterface(adapter.Name);

            string actualMac = WaitForAdapterMac(targetGuid, formatted, TimeSpan.FromSeconds(7));
            if (string.Equals(actualMac, formatted, StringComparison.OrdinalIgnoreCase))
            {
                _logger.Info("MacChanger", $"MAC changed successfully for '{adapter.Name}' -> {actualMac}");
                return new MacChangeResult
                {
                    Status = MacChangeStatus.AppliedExact,
                    AdapterId = adapter.Id,
                    AdapterName = adapter.Name,
                    RequestedMac = formatted,
                    ActualMac = actualMac,
                    SuggestedLaaMac = laaSuggestion,
                    Message = $"MAC address changed to {actualMac} on '{adapter.Name}'."
                };
            }

            _logger.Warn("MacChanger", $"Driver kept MAC '{actualMac}' instead of requested '{formatted}' on '{adapter.Name}'.");
            return new MacChangeResult
            {
                Status = MacChangeStatus.RejectedByDriver,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                RequestedMac = formatted,
                ActualMac = actualMac,
                SuggestedLaaMac = IsLocallyAdministeredUnicast(targetBytes) ? string.Empty : laaSuggestion,
                Message = $"The adapter driver did not apply '{formatted}' (current MAC is '{actualMac}'). Many Windows Wi-Fi drivers require a Locally Administered Unicast address (second hex digit 2, 6, A, or E)."
            };
        }
        catch (Exception ex)
        {
            _logger.Error("MacChanger", $"Failed changing MAC for '{adapter.Name}'.", ex);
            return new MacChangeResult
            {
                Status = MacChangeStatus.Error,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                RequestedMac = formatted,
                SuggestedLaaMac = laaSuggestion,
                Message = ex.Message
            };
        }
    }

    public MacChangeResult RestoreOriginalMac(NetworkAdapterInfo adapter, string? expectedOriginalMac = null)
    {
        ArgumentNullException.ThrowIfNull(adapter);

        if (!OperatingSystem.IsWindows())
        {
            return new MacChangeResult
            {
                Status = MacChangeStatus.UnsupportedPlatform,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                Message = "Restoring network adapter MAC addresses is only supported on Windows."
            };
        }

        if (!NpcapDiagnosticsService.IsCurrentProcessAdministrator())
        {
            return new MacChangeResult
            {
                Status = MacChangeStatus.ElevationRequired,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                Message = "Administrator privileges are required to restore the original MAC address."
            };
        }

        if (!Guid.TryParse(adapter.Id, out Guid targetGuid))
        {
            return new MacChangeResult
            {
                Status = MacChangeStatus.AdapterNotFound,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                Message = $"Adapter ID '{adapter.Id}' is not a valid GUID."
            };
        }

        try
        {
            bool found = WriteNetworkAddressRegistryValue(targetGuid, value: null, deleteValue: true);
            if (!found)
            {
                return new MacChangeResult
                {
                    Status = MacChangeStatus.AdapterNotFound,
                    AdapterId = adapter.Id,
                    AdapterName = adapter.Name,
                    Message = $"Registry entry for adapter '{adapter.Name}' ({targetGuid:B}) was not found."
                };
            }

            _logger.Info("MacChanger", $"Removed NetworkAddress override for '{adapter.Name}' ({targetGuid:B}). Restarting interface...");
            RestartWindowsInterface(adapter.Name);
            string actualMac = WaitForAdapterMac(targetGuid, expectedOriginalMac ?? string.Empty, TimeSpan.FromSeconds(7));

            return new MacChangeResult
            {
                Status = MacChangeStatus.RestoredOriginal,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                RequestedMac = expectedOriginalMac ?? string.Empty,
                ActualMac = actualMac,
                Message = $"Restored original hardware MAC address ({actualMac}) on '{adapter.Name}'."
            };
        }
        catch (Exception ex)
        {
            _logger.Error("MacChanger", $"Failed restoring MAC for '{adapter.Name}'.", ex);
            return new MacChangeResult
            {
                Status = MacChangeStatus.Error,
                AdapterId = adapter.Id,
                AdapterName = adapter.Name,
                Message = ex.Message
            };
        }
    }

    private static bool WriteNetworkAddressRegistryValue(Guid targetGuid, string? value, bool deleteValue)
    {
        if (!OperatingSystem.IsWindows())
            return false;

        using RegistryKey? classKey = Registry.LocalMachine.OpenSubKey(NetClassRegistryPath, writable: true);
        if (classKey is null)
            return false;

        foreach (string subName in classKey.GetSubKeyNames())
        {
            if (subName.Length != 4 || !int.TryParse(subName, out _))
                continue;

            using RegistryKey? subKey = classKey.OpenSubKey(subName, writable: true);
            if (subKey is null)
                continue;

            string? cfgId = subKey.GetValue("NetCfgInstanceId") as string;
            if (string.IsNullOrWhiteSpace(cfgId) || !Guid.TryParse(cfgId, out Guid subGuid) || subGuid != targetGuid)
                continue;

            if (deleteValue)
            {
                subKey.DeleteValue("NetworkAddress", throwOnMissingValue: false);
            }
            else if (!string.IsNullOrEmpty(value))
            {
                subKey.SetValue("NetworkAddress", value, RegistryValueKind.String);
            }

            return true;
        }

        return false;
    }

    private void RestartWindowsInterface(string adapterName)
    {
        RunNetshToggle(adapterName, enable: false);
        Thread.Sleep(900);
        RunNetshToggle(adapterName, enable: true);
    }

    private void RunNetshToggle(string adapterName, bool enable)
    {
        if (!OperatingSystem.IsWindows())
            return;

        string netshPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
        var psi = new ProcessStartInfo
        {
            FileName = netshPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("interface");
        psi.ArgumentList.Add("set");
        psi.ArgumentList.Add("interface");
        psi.ArgumentList.Add($"name={adapterName}");
        psi.ArgumentList.Add(enable ? "admin=enabled" : "admin=disabled");

        using Process? proc = Process.Start(psi);
        if (proc is null)
            throw new InvalidOperationException("Failed to launch netsh.exe to restart network adapter.");

        string stdErr = proc.StandardError.ReadToEnd();
        if (!proc.WaitForExit(15000))
        {
            try { proc.Kill(); } catch { }
            throw new TimeoutException($"netsh timed out while {(enable ? "enabling" : "disabling")} '{adapterName}'.");
        }

        if (proc.ExitCode != 0 && enable)
        {
            _logger.Warn("MacChanger", $"netsh enable exited with code {proc.ExitCode}: {stdErr.Trim()}");
        }
    }

    private static string WaitForAdapterMac(Guid targetGuid, string expectedFormattedMac, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        string lastSeen = string.Empty;

        while (DateTime.UtcNow < deadline)
        {
            try
            {
                NetworkInterface? nic = NetworkInterface.GetAllNetworkInterfaces()
                    .FirstOrDefault(n => Guid.TryParse(n.Id, out Guid g) && g == targetGuid);

                if (nic is not null)
                {
                    byte[] bytes = nic.GetPhysicalAddress().GetAddressBytes();
                    if (bytes.Length == 6)
                    {
                        lastSeen = ArpPacketCodec.FormatMac(bytes);
                        if (!string.IsNullOrEmpty(expectedFormattedMac) &&
                            string.Equals(lastSeen, expectedFormattedMac, StringComparison.OrdinalIgnoreCase))
                        {
                            return lastSeen;
                        }
                    }
                }
            }
            catch { }

            Thread.Sleep(500);
        }

        return lastSeen;
    }
}
