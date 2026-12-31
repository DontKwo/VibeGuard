# Known Limitations & Platform Capability Matrix

VibeGuard never fakes unsupported features. Every control below displays its exact platform support level directly inside the user interface.

| Capability | Windows | macOS | Linux | Android | Browser (GitHub Pages) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Static Check & Format Parsing** | Full | Full | Full | Full (SAF / Share intent) | Partial (lighter YARA-X ruleset; browser RAM limits; no OS cert store CRL/OCSP) |
| **Download Origin Metadata** | Full (`Zone.Identifier`) | Full (`com.apple.quarantine`) | Partial (`user.xdg.origin.url`) | Impossible (OS hides origin xattrs) | Impossible (Web File API strips metadata) |
| **Optional ClamAV Local DB** | Partial (opt-in local `clamd`) | Partial (opt-in local `clamd`) | Partial (opt-in local `clamd`) | Impossible | Impossible |
| **Network Control & Timers** | Full (WFP) | Partial (`pfctl`; full path filtering requires Apple `NEFilterDataProvider`) | Full (`nftables` + cgroup v2) | Partial (local `VpnService`; conflicts with other VPNs) | Impossible |
| **Process Tree & Group Freeze** | Full (Job Objects + `NtSuspendProcess`) | Partial (`SIGSTOP`; child-spawn race without Apple `EndpointSecurity`) | Full (`cgroup.freeze` + `SIGSTOP`) | Impossible without root/Shizuku (optional ADB/Shizuku lists/stops user apps only) | Impossible |
| **Admin & Startup Control** | Partial (running token is immutable; offers Freeze/Kill/Restart unelevated) | Partial (running UID 0 immutable; timed `sudoers.d` expiry) | Partial (running UID 0 immutable; timed `sudoers.d`/`polkit` expiry) | Impossible (audits Device Admin / Accessibility permissions only) | Impossible |
| **Sandboxed Execution** | Partial (AppContainer + Job Objects; older Win32 UI caveats) | Partial (Apple Seatbelt `sandbox-exec` unsupported for modern profiles; VM requires `Virtualization` entitlement) | Full (namespaces + Landlock + seccomp + cgroups v2; X11 clipboard caveat) | Impossible for third-party apps | Impossible |

## Key Platform Notes

1. **Running Process Tokens**: Windows, macOS, and Linux kernels do not allow dynamically stripping admin/root privileges from an already-running process. VibeGuard offers **Freeze**, **Terminate**, or **Restart unelevated** instead.
2. **Always-Sandbox Wrappers & Windows IFEO**: VibeGuard creates per-app wrapper launchers cleanly without elevation. System-wide interception of raw double-clicked `.exe` launches uses Windows Image File Execution Options (`HKLM\...\Image File Execution Options\<exe>\Debugger`), which requires Administrator permission when toggled and is cleanly removed by **Remove rule** or **Undo all**.
3. **VirusTotal Secondary Review**: Files link to their SHA-256 reports, and URLs and public repos link to URL searches. Desktop and CLI support hash lookups with a VirusTotal API key. Desktop can also upload a confirmed local file (up to 32 MB by path or 8 MiB when dropped) or a ZIP of files checked through **Pick a folder** (up to 200 files and 8 MiB before packaging). The browser can prepare the same ZIP, but uploads must be completed on VirusTotal because its API restricts browser requests. For folders entered by path or above the ZIP limit, use **Pick a folder** or prepare your own ZIP. VirusTotal may share submissions; no file bytes are uploaded automatically.
4. **Android VPN Conflict**: Non-root per-app blocking uses Android `VpnService`, which replaces any active third-party VPN while enabled.
5. **Android 2026 Developer Verification**: Sideloaded APKs on certified Android devices require developer key registration in the Google Android Developer Console or manual user bypass via Android's Advanced Flow.
6. **Browser Scan Scope**: The browser scanner runs 100% locally in a WebAssembly Web Worker with zero uploads, using a lighter ruleset than the desktop engine.

## Related Documentation

- [Project Overview](../README.md)
- [User Guide](USER_GUIDE.md)
- [System Architecture](ARCHITECTURE.md)
- [Desktop Installation Guide](INSTALLATION.md)
- [Android APK Installation Guide](APK_INSTALLATION.md)
