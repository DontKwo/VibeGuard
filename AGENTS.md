# VibeGuard Agent Instructions

## Project Rules

1. **Second-Layer Guarantee**: VibeGuard works alongside built-in OS security controls and never weakens, hooks, or disables Defender, SmartScreen, UAC, macOS Gatekeeper/SIP/XProtect, AppArmor/SELinux, or Play Protect.
2. **Honest Capabilities**: Every platform feature that is `Partial` or `Impossible` must state its limitation plainly in both [Known Limitations](docs/KNOWN_LIMITATIONS.md) and the live UI. Never emit fake `"Connected"` stubs or silent unsandboxed launches.
3. **Verdict Vocabulary**: Scanner verdicts must only be `Known malicious`, `Suspicious`, `No threats found`, or `Not fully checked` with plain-English reasons. Never output the word `"Safe"` as a verdict.
4. **Hostile Input Isolation**: All file, archive, and repo scanners enforce strict byte-size, entry-count, decompression-ratio, recursion-depth, and timeout bounds inside `#![forbid(unsafe_code)]` Rust modules.
5. **Privilege Separation**: Desktop GUIs run unelevated and invoke only fixed, schema-validated commands on `vibeguardd` over authenticated local IPC.
6. **Testing Safety**: Test detection logic exclusively with the standard EICAR test string and harmless synthetic dummy binaries/scripts.

## Related Documentation

- [Project Overview](README.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [Known Limitations](docs/KNOWN_LIMITATIONS.md)
- [Developer Guide](docs/DEVELOPMENT.md)
