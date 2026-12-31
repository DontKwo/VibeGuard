# System Architecture

VibeGuard separates untrusted parsing, user interface rendering, and privileged enforcement into isolated trust zones.

---

## Crate & App Layout

- `crates/vibeguard-core`: `#![forbid(unsafe_code)]` static content sniffer, bounded archive walker, PE/ELF/Mach-O/APK/IPA parsers, secret/CI/repo scanner, and **YARA-X** (`BSD-3-Clause`) engine.
- `crates/vibeguard-wasm`: `wasm-bindgen` exports compiled to `wasm32-unknown-unknown` for client-side Web Worker execution on GitHub Pages.
- `crates/vibeguard-policy`: SQLite WAL rule ledger, timer expiration and reboot reconciler, quarantine vault encoder, snapshot diff engine, last-admin safety guard, and Markdown/JSON exporters.
- `crates/vibeguard-platform`: OS adapters for Windows, macOS, and Linux, capability matrix reporter, download origin readers, optional local `clamd`/`clamscan` process handoff, and fixed helper command validator.
- `crates/vibeguard-cli` (`vibeguardctl`): Headless scanner, `--self-test`, and `--recover` entrypoints.
- `crates/vibeguardd`: Minimal privileged helper accepting only schema-validated `HelperCommand` messages over authenticated local IPC.
- `apps/web`: Shared React 19 + Vite + TypeScript UI powering both GitHub Pages and the Tauri v2 desktop window.
- `apps/desktop`: Tauri v2 native desktop host (`windows_subsystem = "windows"`, native icon, `--self-test`).
- `apps/android`: Kotlin + Jetpack Compose app wrapping `vibeguard-core` via JNI, local `VpnService` firewall, and `PackageManager` auditor.

## Related Documentation

- [Project Overview](../README.md)
- [Known Limitations](KNOWN_LIMITATIONS.md)
- [Developer Guide](DEVELOPMENT.md)
- [Third-Party Notices](../THIRD_PARTY_NOTICES.md)
