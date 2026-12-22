# H-arpscan

**H-arpscan** is a modern, independent Windows 10/11 (64-bit) Layer-2 ARP network discovery application and CLI tool built with **C# / .NET 10 / WPF (MVVM)** and **Npcap**.

It provides real Ethernet-level ARP scanning (analogous to Linux `arp-scan`) without relying on ICMP `ping` or stale Windows ARP cache tables, combined with a bilingual (Arabic RTL / English LTR) desktop UI, Dark/Light themes, OUI vendor lookup, SQLite scan history & diffing, and multi-format reporting.

---

## Developer & Contact

- **Developer**: `asydalwr`
- **GitHub**: <https://github.com/asydalwr>
- **Phone / WhatsApp**: `+967776797221`
- **Telegram**: [@riv_m4](https://t.me/riv_m4)
- **Instagram**: [@riv.m4](https://instagram.com/riv.m4)
- **Facebook**: [riv.m4](https://facebook.com/riv.m4)

---

## Key Features

- **Real Layer-2 Ethernet ARP Engine**: Sends authentic Ethernet ARP Requests (`EtherType 0x0806`) via Npcap (`wpcap.dll` P/Invoke) and captures live ARP Replies using kernel-level BPF filtering (`arp`).
- **Fast & Non-Blocking UI**: Background capture/send pipeline, zero-allocation ARP request buffer reuse, throttled progress, batched DataGrid updates, and SQLite WAL mode.
- **Accurate Adapter Discovery**: Matches Windows IP Helper interfaces with Npcap `\Device\NPF_{GUID}` devices, classifies Ethernet / Wi-Fi / Virtual / VPN / Bluetooth / Loopback adapters, and prevents selecting unsuitable interfaces with clear explanations.
- **CIDR & Range Math**: Supports Auto Local Subnet, Manual CIDR (`/16` to `/32`, including RFC 3021 `/31` and single-host `/32`), IPv4 ranges, and single IPs, with network/broadcast handling and out-of-subnet confirmation prompts.
- **Conflict & Duplicate Detection**: Detects multiple MAC addresses claiming the same IPv4 address without hiding conflicts; updates RTT accurately across retries.
- **Local OUI Vendor Lookup**: Includes a built-in IEEE MA-L seed database, locally administered (randomized MAC) detection, local CSV/TXT/manuf import, and user-triggered official IEEE OUI CSV updates.
- **Optional Passive Hostname Resolution**: Toggleable Reverse DNS (`PTR`) lookup with per-host timeout.
- **Scan History & Comparison**: Persists sessions and discovered devices locally in SQLite (`winsqlite3.dll`) and highlights new devices, disappeared devices, and MAC changes compared to previous scans.
- **Reporting & Exports**: Export to **CSV** (UTF-8 BOM), **JSON**, **HTML** (RTL/LTR responsive report), or copy rows to clipboard.
- **Bilingual & Themed UI**: Switch dynamically between **Arabic (RTL)** and **English (LTR)**, and between **Dark** and **Light** themes.
- **Scriptable CLI**: `h-arpscan-cli.exe` for authorized automated scans and JSON/CSV/HTML output.
- **Authorized Local Use Only**: No ARP spoofing, ARP poisoning, MitM, port scanning, or external telemetry.

---

## Requirements

- **OS**: Windows 10 or Windows 11 (64-bit / x64).
- **Runtime / SDK**: .NET 10 Desktop Runtime (or .NET 10 SDK to build from source).
- **Packet Driver**: [Npcap](https://npcap.com/#download) installed on the target system.
  - Note: H-arpscan does **not** bundle or silently install Npcap. If Npcap is missing or configured in `AdminOnly` mode without elevation, the built-in diagnostics panel explains the exact status and provides official download links.

---

## Installing

Run **`setup.exe`** from `dist\installer\setup.exe` *(note: local builds use a self-signed certificate unless `-CertThumbprint` is provided, so Windows SmartScreen may show an Unknown Publisher prompt)*, or build from source:

```powershell
# Restore packages (online, or offline from local NuGet cache)
dotnet restore WinArpExplorer.sln -p:Platform=x64

# Run automated unit and integration tests
dotnet run --project tests\WinArpExplorer.Tests\WinArpExplorer.Tests.csproj -c Release -p:Platform=x64

# Build Release
dotnet build WinArpExplorer.sln -c Release -p:Platform=x64 --no-restore
```

---

## Usage

### Desktop Application (`H-arpscan.exe`)
1. Launch `H-arpscan.exe`.
2. Verify **Npcap Status** and **Active Adapter** on the Dashboard.
3. Select **Auto Local Subnet** (default) or specify a CIDR / IP range, adjust timeout/retries/rate, and click **Start Scan**.
4. Filter, sort, inspect device details (double-click or context menu), compare against prior scans in **History**, or export to CSV/JSON/HTML.

### CLI (`h-arpscan-cli.exe`)
```powershell
h-arpscan-cli --check-npcap
h-arpscan-cli --list-adapters
h-arpscan-cli --scan --timeout 1000 --retries 2 --rate 300 --strict-conflicts
h-arpscan-cli --scan --interface "Wi-Fi" --target 192.168.1.0/24 --resolve-dns --json --json-out scan.json --csv scan.csv --html report.html
h-arpscan-cli --scan --no-history --json
h-arpscan-cli --oui 00:50:56:11:22:33
h-arpscan-cli --about
```

---

## License

MIT License — see [LICENSE](LICENSE). Npcap is third-party software governed by its own license terms at <https://npcap.com/>.
