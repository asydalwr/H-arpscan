# Changelog

## [1.0.0] - 2026-12-06

### Added
- Rebranded application, CLI, icon, and installer as **H-arpscan** (`H-arpscan.exe`, `h-arpscan-cli.exe`, `setup.exe`) by `asydalwr` (<https://github.com/asydalwr>).
- Multi-resolution application icon (`h-arpscan.ico`, 16x16 to 256x256).
- Dedicated **About & Developer** tab in WPF UI and `--about` command in CLI with GitHub, Phone (`+967776797221`), Telegram (`@riv_m4`), Instagram (`@riv.m4`), and Facebook (`riv.m4`).
- Signed `setup.exe` graphical installer with Add/Remove Programs integration, shortcuts, uninstaller, and Npcap detection.
- Performance & stability optimizations: offloaded Npcap/SQLite/adapter work off UI thread, zero-allocation frame buffer reuse in `ArpScanEngine`, batched `DispatcherTimer` UI updates, SQLite WAL mode, thread-safe `ReaderWriterLockSlim` Npcap handle lifecycle, and fixed IPv4 `ScopeId` JSON serialization.
