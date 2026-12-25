# Desktop Installation Guide

Install and launch VibeGuard on your computer without Rust, Node.js, or developer tools.

---

## Platform Installation Instructions

### Windows

1. Download `VibeGuard-Windows-Setup.exe` from [Latest Releases](https://github.com/DontKwo/VibeGuard/releases/latest).
2. Double-click the setup installer to install VibeGuard, register it in Windows Installed Apps / Programs & Features, and add Desktop + Start Menu shortcuts.
3. If **Microsoft Defender SmartScreen** displays *"Windows protected your PC"*:
   - Click **More info**.
   - Confirm the file came from `DontKwo/VibeGuard`, then click **Run anyway** at your own discretion.
4. Alternative unblock method: Right-click `VibeGuard-Windows-Setup.exe` -> **Properties** -> check **Unblock** near the bottom under Security -> click **Apply** and **OK** -> run setup normally.

### macOS

1. Download `VibeGuard-macOS.dmg` from [Latest Releases](https://github.com/DontKwo/VibeGuard/releases/latest).
2. Double-click the `.dmg` disk image and drag **`VibeGuard.app`** into your **Applications** folder.
3. On macOS Sonoma and Sequoia, approve an independently distributed app in **System Settings**:
   - Double-click `VibeGuard.app` once so macOS shows the blocked notice, then click **OK** (or **Done**).
   - Open **System Settings** -> **Privacy & Security** -> scroll to the **Security** section.
   - Next to `"VibeGuard.app was blocked"`, click **Open Anyway** and confirm with your password or Touch ID.
4. Developer Terminal Alternative (when working locally): run `xattr -cr /Applications/VibeGuard.app` in Terminal, then open `VibeGuard.app` normally.

### Linux

1. Download `VibeGuard-Linux.deb` (Debian/Ubuntu) or `VibeGuard-Linux.tar.gz` from [Latest Releases](https://github.com/DontKwo/VibeGuard/releases/latest).
2. Install the `.deb` package with `sudo apt install ./VibeGuard-Linux.deb` (or extract `VibeGuard-Linux.tar.gz` and run `chmod +x vibeguard && ./vibeguard`).

---

## Verifying a Download

Builds are independently distributed without commercial signing certificates unless release signing keys are configured. Each release includes a `SHA256SUMS.txt` manifest.

### Windows
Run `Get-FileHash .\VibeGuard-Windows-Setup.exe -Algorithm SHA256` in PowerShell and compare with `SHA256SUMS.txt`.

### macOS
Run `shasum -a 256 VibeGuard-macOS.dmg` in Terminal and compare with `SHA256SUMS.txt`.

### Linux
Run `sha256sum -c SHA256SUMS.txt --ignore-missing` in the download directory.

---

## Clean Uninstall

### Windows
Run `vibeguardctl --recover` first to clear any active rules, then uninstall **VibeGuard** normally from Windows **Installed Apps / Programs & Features** (or run the installed uninstaller).

### macOS
Run `vibeguardctl --recover`, remove `/Applications/VibeGuard.app`, and delete `~/Library/Application Support/VibeGuard`.

### Linux
Run `vibeguardctl --recover`, remove the extracted `vibeguard` binaries, and delete `~/.local/share/VibeGuard`.

---

## Safety & Authenticity Warning

- **Official `main` Releases Only**: Download VibeGuard exclusively from [DontKwo/VibeGuard Releases](https://github.com/DontKwo/VibeGuard/releases/latest).
- **Fork Warning**: Never download builds from forked repositories unless you have verified the source code yourself and know they do not contain malware. Only official `main` releases are maintained by the author, and I make no promises.
- **Bypassing Security Prompts**: Because independent open-source executables do not carry paid commercial signing certificates, Windows and macOS will warn that the app is unrecognized or potentially unsafe. Bypassing these warnings is strictly at your own discretion, and the software is provided "AS IS" with zero liability.

---

## Related Documentation

- [Project Overview](../README.md)
- [User Guide](USER_GUIDE.md)
- [Known Limitations](KNOWN_LIMITATIONS.md)
- [Developer Guide](DEVELOPMENT.md)
- [Security Policy](../SECURITY.md)
- [MIT License](../LICENSE)
