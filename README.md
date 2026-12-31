<p align="center">
  <img src="assets/logo.png" alt="VibeGuard Logo" width="240" />
</p>

# VibeGuard

**Second-layer pre-run software checker, network control, process grouping, and sandbox launcher across desktop, Android, and browser.**

VibeGuard inspects executables, installers, packages, archives, scripts, and source repositories locally before they run without weakening built-in operating system defenses. Desktop and Android editions also add per-app network timers, process tree controls, and sandboxed execution where the platform supports them.

Try the zero-install [Browser Scanner on GitHub Pages](https://dontkwo.github.io/VibeGuard/) (lighter client-side scan with no OS control hooks).

---

## Download

| Platform | Download | How to Install |
| :--- | :--- | :--- |
| **Browser (Web)** | [Open Browser Scanner](https://dontkwo.github.io/VibeGuard/) | Zero install via WebAssembly ([User Guide](docs/USER_GUIDE.md#1-check-anything)) |
| **Windows** | [VibeGuard-Windows-Setup.exe](https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Windows-Setup.exe) | [Windows Install Steps](docs/INSTALLATION.md#windows) |
| **macOS** | [VibeGuard-macOS.dmg](https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-macOS.dmg) | [macOS Install Steps](docs/INSTALLATION.md#macos) |
| **Linux** | [VibeGuard-Linux.tar.gz](https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Linux.tar.gz) (`VibeGuard-Linux.deb` on Releases) | [Linux Install Steps](docs/INSTALLATION.md#linux) |
| **Android** | [VibeGuard-Android.apk](https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Android.apk) | [Android APK Guide](docs/APK_INSTALLATION.md) |

Browse release notes on [All Releases](https://github.com/DontKwo/VibeGuard/releases/latest).

---

## Screenshots

<p align="center">
  <img src="assets/screenshots/01_desktop_main.png" alt="VibeGuard Desktop Main Screen" width="540" />
  <img src="assets/screenshots/02_android_main.png" alt="VibeGuard Android Main Screen" width="210" />
</p>

---

## How to Use

1. **Download VibeGuard** from the table above or open the [Browser Scanner](https://dontkwo.github.io/VibeGuard/) to inspect files with zero installation.
2. **Follow the platform install guide** if SmartScreen, macOS Gatekeeper, or Android Play Protect prompts you on an independent release.
3. **Drop any file, package, archive, or folder** into the Check view to inspect its true content type, signatures, permissions, and plain-English verdict.
4. **Apply network rules, process tree controls, or sandbox presets** from the desktop tabs or manage per-app VPN rules on Android.

---

## Key Features

- **Pre-Run Static Inspection**: Checks Windows PE/MSI, macOS Mach-O/DMG/PKG, Linux ELF/AppImage/DEB/RPM/Flatpak/Snap, Android APK/AAB/APKS/XAPK, iOS IPA, scripts, macro documents, extensions, and source repositories locally.
- **Plain-English Verdicts**: Reports `Known malicious`, `Suspicious`, `No threats found`, or `Not fully checked` with clear reasons and never claims `"Safe"`.
- **Network, Process, Admin, and Sandbox Controls**: Per-app firewall timers, panic lockdown, group freeze/resume with critical process protection, timed elevation guards, and sandbox presets.
- **Open Source and Local-First**: Runs entirely on your device with zero telemetry and zero automatic file uploads under the [MIT License](LICENSE).

---

## Documentation

### User Documentation
- [User Guide](docs/USER_GUIDE.md)
- [Desktop Installation Guide](docs/INSTALLATION.md)
- [Android APK Installation Guide](docs/APK_INSTALLATION.md)
- [Known Limitations](docs/KNOWN_LIMITATIONS.md)
- [Frequently Asked Questions](docs/FAQ.md)

### Developer Documentation
- [Developer Guide](docs/DEVELOPMENT.md)
- [System Architecture](docs/ARCHITECTURE.md)

### AI & Technical Documentation
- [AI Agent Rules](AGENTS.md)

### Legal & Security Policies
- [Security Policy](SECURITY.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [MIT License](LICENSE)

---

## Safety & Disclaimers

- **Official `main` Releases Only**: Only download installers, executables, or APKs from [DontKwo/VibeGuard](https://github.com/DontKwo/VibeGuard/releases/latest) (`main` branch). Never download forked builds unless you are certain they contain no malware; only the `main` release stream is maintained by the author, and I make no promises.
- **OS & Phone Security Warnings**: Windows SmartScreen, macOS Gatekeeper, and Android Play Protect will likely flag independently published apps as unrecognized or unsafe. Bypassing those prompts is strictly at your own discretion. Follow [Desktop Installation Guide](docs/INSTALLATION.md) or [Android APK Installation Guide](docs/APK_INSTALLATION.md) for exact steps.
- **AS-IS Disclaimer**: Provided "AS IS" under the [MIT License](LICENSE) with zero warranty or liability. Use at your own risk and back up important data before modifying files or system settings.
