# Third-Party Notices

VibeGuard incorporates and interoperates with open-source components under permissive licenses:

| Component | License | Role |
| :--- | :--- | :--- |
| YARA-X (`yara-x`) | BSD-3-Clause | Built-in static rule scanner across native and browser WebAssembly targets |
| Goblin (`goblin`) | MIT | Pure-Rust PE, ELF, and Mach-O binary format parser |
| `zip` / `tar` / `flate2` / `ar` | MIT / Apache-2.0 | Pure-Rust bounded archive and Debian package inspection |
| `sha2` / `blake3` | MIT / Apache-2.0 / CC0-1.0 | Cryptographic file hashing |
| React 19 & Vite | MIT | Cross-platform Web and Tauri desktop user interface |
| Tauri v2 | MIT / Apache-2.0 | Desktop WebView host and native command bridge |
| Jetpack Compose & AndroidX | Apache-2.0 | Native Android UI and VPN/package inspection runtime |
| Optional External ClamAV (`clamd`/`clamscan`) | GPLv2 (external user-installed process) | Optional desktop local daemon scan invoked over socket/CLI without static or dynamic linking |

## Related Documentation

- [Project Overview](README.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [MIT License](LICENSE)
