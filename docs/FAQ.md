# Frequently Asked Questions

## Common Questions

### Why does VibeGuard never report a file as "Safe"?
Static and heuristic checks can find known signatures or suspicious indicators (`Known malicious` or `Suspicious`), or confirm none were detected (`No threats found`), or report incomplete coverage (`Not fully checked`). Saying `"Safe"` gives false certainty about zero-day behavior.

### Does VibeGuard disable Windows Defender, macOS Gatekeeper, or Play Protect?
No. VibeGuard runs as an additive second layer and never disables, hooks, or weakens built-in operating system security controls.

### Does the browser version upload my files?
No. Files and folders dropped into the GitHub Pages scanner are analyzed strictly inside local browser memory using WebAssembly in a Web Worker. When you paste a public GitHub repository URL, only your browser fetches that public repository archive directly from GitHub to scan it locally.

### Why can't Android freeze or sandbox other apps?
Android's OS security model isolates every app by UID without root access. VibeGuard uses standard Android `VpnService` for per-app network timers and `PackageManager` for auditing installed permissions and signer changes.

## Related Documentation

- [Project Overview](../README.md)
- [User Guide](USER_GUIDE.md)
- [Known Limitations](KNOWN_LIMITATIONS.md)
- [Security Policy](../SECURITY.md)
