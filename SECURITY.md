# Security Policy

## Supported Versions & Official Releases

| Version / Branch | Supported | Notes |
| :--- | :--- | :--- |
| `main` (Latest `vX.Y.Z` Release) | Yes | Actively maintained official release stream |
| Forks, Mirrors, and Older Tags | No | Unverified and unsupported |

Official binaries and installers are distributed exclusively from the primary `DontKwo/VibeGuard` repository on GitHub (`main` branch and official [Releases](https://github.com/DontKwo/VibeGuard/releases/latest)).

- **Fork Safety Warning**: Do **not** download or run installers, executables, or APKs from forked repositories or third-party mirrors unless you have verified the source code yourself and confirmed they contain no malware. Only `DontKwo/VibeGuard` `main` builds are maintained by the author.
- **OS & Mobile Security Prompts**: Because VibeGuard is published independently without paid commercial code-signing certificates or Play Store review, Windows SmartScreen, macOS Gatekeeper, and Android Play Protect may warn that the download is unrecognized or potentially unsafe. Review [Desktop Installation Guide](docs/INSTALLATION.md) (or [Android APK Installation Guide](docs/APK_INSTALLATION.md) where applicable) and bypass security prompts strictly at your own discretion.
- **Built-In OS Protections**: VibeGuard is designed as a second layer alongside Microsoft Defender, Windows UAC, macOS Gatekeeper, XProtect, SIP, Linux AppArmor/SELinux, and Android Play Protect. Never disable built-in OS security controls.

## Warranty & Liability Disclaimer

VibeGuard is provided "AS IS" under the [MIT License](LICENSE), without warranty of any kind, express or implied. The author makes no guarantees regarding availability, accuracy, or fitness for a particular purpose, and assumes zero responsibility or liability for any data loss, device changes, system configuration changes, or damages arising from downloading, installing, or running this software. You use this software entirely at your own risk and discretion.

## Reporting a Vulnerability

If you discover a security issue in `DontKwo/VibeGuard`:

1. **Do not** disclose exploit details or credentials in a public GitHub Issue.
2. Open a [Private Vulnerability Report](https://github.com/DontKwo/VibeGuard/security/advisories/new) on GitHub.
3. Include reproduction steps, affected operating system or version, and any suggested fix.

## Related Documentation

- [Project Overview](README.md)
- [User Guide](docs/USER_GUIDE.md)
- [Desktop Installation Guide](docs/INSTALLATION.md)
- [Android APK Installation Guide](docs/APK_INSTALLATION.md)
- [Known Limitations](docs/KNOWN_LIMITATIONS.md)
- [Developer Guide](docs/DEVELOPMENT.md)
- [License](LICENSE)
