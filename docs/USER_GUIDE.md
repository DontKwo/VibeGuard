# User Guide

VibeGuard helps you inspect software before running it and control network access, process groups, elevation exposure, and sandboxing afterward.

---

## 1. Check Anything

- **Browser Version**: Open the GitHub Pages app, drag any file, APK, archive, or folder onto the dropzone, or paste a public GitHub repository URL to inspect it locally inside your browser.
- **Desktop & Android**: Select files, folders, downloads, or shared APKs. VibeGuard detects the true file type from content bytes before trusting extensions.
- **Verdict Meanings**:
  - `Known malicious`: Matched a confirmed threat signature (such as EICAR) or a critical signer mismatch.
  - `Suspicious`: Triggered heuristic warnings (obfuscated scripts, high-risk permissions, unsigned sensitive imports, zip-slip paths, or build hooks).
  - `No threats found`: Checked bytes matched no known malicious rules or suspicious heuristics. This does not guarantee safety.
  - `Not fully checked`: Size, archive depth, encryption, or container limits prevented inspecting every inner byte.

## 2. Network, Process, Admin & Sandbox Tabs

- **Network Control**: Block apps or groups on Wi-Fi, wired, or mobile data with automatic disconnect/reconnect timers and an instant **Panic Lockdown** + **Undo All** restore.
- **Processes**: View parent/child trees and automatic groups by publisher, folder, or process tree (similar-name matches are marked `Hint only`). Freeze, resume, or stop groups while critical OS processes remain locked.
- **Admin & Startup**: Audit elevated processes and startup tasks. Because OS kernels cannot strip privileges from an already-running process, use **Freeze**, **Terminate**, or **Restart unelevated**.
- **Sandboxes**: Launch apps or repository builds using strict presets (`Strict Offline`, `Build Repo`, `Browser / Document`). VibeGuard never falls back silently to unsandboxed execution.

## 3. Recovery Mode

If a network block or freeze prevents normal access, run `vibeguardctl --recover` or click **Undo All** in the UI to clear active VibeGuard rules and resume paused user processes.

## Related Documentation

- [Project Overview](../README.md)
- [Known Limitations](KNOWN_LIMITATIONS.md)
- [Desktop Installation Guide](INSTALLATION.md)
- [Android APK Installation Guide](APK_INSTALLATION.md)
- [Frequently Asked Questions](FAQ.md)
