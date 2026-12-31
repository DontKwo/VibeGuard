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

## 2. Check Files, Internet & Admin, and Safe Sandbox Tabs

- **Check Files**: Drop files, installers, archives, shortcuts, or folders, paste website links or direct `.exe`/installer download links, or batch-scan installed applications (`My Installed Apps`, `All Program Folders`, or `Everything`).
- **Internet & Admin**: Manage outbound Internet rules and Administrator privileges in one consolidated screen. Filter by blocked status (`Internet blocked`, `Admin blocked`, `Blocked in both`, `Not blocked`), group apps by similarity, pause blocks temporarily, unlock Admin once per session, or use **Block All Internet** + **Undo All**.
- **Safe Sandbox**: Filter and group apps by sandbox status (`Permanent .EXE wrapped`, `Safe Shortcut wrapper`, or `Not sandboxed yet`), bundle multiple programs under shared rules, and launch isolated with strict memory, timer, clipboard, and network limits.

## 3. Recovery Mode

If a network block or freeze prevents normal access, run `vibeguardctl --recover` or click **Undo All** in the UI to clear active VibeGuard rules and resume paused user processes.

## Related Documentation

- [Project Overview](../README.md)
- [Known Limitations](KNOWN_LIMITATIONS.md)
- [Desktop Installation Guide](INSTALLATION.md)
- [Android APK Installation Guide](APK_INSTALLATION.md)
- [Frequently Asked Questions](FAQ.md)
