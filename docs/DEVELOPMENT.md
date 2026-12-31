# Developer Guide

Build, test, and lint VibeGuard locally across Rust, WebAssembly, React 19, Tauri, and Android.

---

## Prerequisites

- Rust 1.95+ with `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`) and `wasm-pack`
- Node.js 22+ and npm
- Python 3.12+ with `uv` (for strict linting and screenshot audits)
- Android Studio / JDK 17 / Android SDK 35 (when building the Android APK)

## Common Commands

```bash
# Run Rust unit tests (uses EICAR + harmless synthetic fixtures only)
cargo test --workspace

# Run executable self-test
cargo run -p vibeguard-cli -- --self-test

# Build browser WebAssembly module
wasm-pack build crates/vibeguard-wasm --target web --out-dir ../../apps/web/pkg

# Build and test web frontend
cd apps/web && npm ci && npm run build && npm test

# Build Android APK
cd apps/android && ./gradlew testDebugUnitTest assembleRelease
```

## Checksums & Release Verification

Releases publish `SHA256SUMS.txt` alongside Windows, macOS, Linux, and Android artifacts, plus GitHub Pages deployment for the zero-install browser scanner.

## Related Documentation

- [Project Overview](../README.md)
- [System Architecture](ARCHITECTURE.md)
- [Known Limitations](KNOWN_LIMITATIONS.md)
- [Security Policy](../SECURITY.md)
