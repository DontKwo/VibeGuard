use serde::{Deserialize, Serialize};

/// Plain-English verdict categories; never emits "Safe".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    KnownMalicious,
    Suspicious,
    NoThreatsFound,
    NotFullyChecked,
}

impl Verdict {
    /// Human-readable verdict label.
    pub fn label(self) -> &'static str {
        match self {
            Self::KnownMalicious => "Known malicious",
            Self::Suspicious => "Suspicious",
            Self::NoThreatsFound => "No threats found",
            Self::NotFullyChecked => "Not fully checked",
        }
    }
}

/// Content-sniffed file, package, or container type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    WindowsPe,
    WindowsMsi,
    MacOsMachO,
    MacOsAppBundle,
    MacOsDmg,
    MacOsPkg,
    LinuxElf,
    LinuxAppImage,
    LinuxDeb,
    LinuxRpm,
    LinuxFlatpak,
    LinuxSnap,
    AndroidApk,
    AndroidAab,
    AndroidApks,
    AndroidXapk,
    IosIpa,
    Script,
    MacroDocument,
    BrowserExtension,
    DiskImage,
    Shortcut,
    Archive,
    SourceRepo,
    WebUrl,
    PlainText,
    UnknownBinary,
}

/// Engine profile reflecting native vs browser WASM rule coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineProfile {
    DesktopFull,
    DesktopWithClamd,
    AndroidNative,
    BrowserLiteWasm,
}

/// Finding severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Malicious,
}

/// Resource bounds protecting against hostile archives and huge inputs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ScanLimits {
    pub max_file_bytes: usize,
    pub max_decompressed_bytes: usize,
    pub max_archive_entries: usize,
    pub max_depth: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: usize::MAX,
            max_decompressed_bytes: 1024 * 1024 * 1024,
            max_archive_entries: 16384,
            max_depth: 8,
        }
    }
}

impl ScanLimits {
    /// Limits suited for browser Web Worker RAM budgets without blocking ordinary installers.
    pub fn browser_default() -> Self {
        Self {
            max_file_bytes: 512 * 1024 * 1024,
            max_decompressed_bytes: 512 * 1024 * 1024,
            max_archive_entries: 8192,
            max_depth: 6,
        }
    }
}

/// Individual finding surfaced during static analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub path: String,
}

/// Parsed native binary metadata (PE, ELF, Mach-O).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryInspection {
    pub format: String,
    pub architecture: String,
    pub has_embedded_signature: bool,
    pub suspicious_imports: Vec<String>,
    pub packed_hint: Option<String>,
}

/// Parsed Android package audit summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AndroidPackageReport {
    pub package_name: Option<String>,
    pub permissions: Vec<String>,
    pub high_risk_permissions: Vec<String>,
    pub exported_components: Vec<String>,
    pub trackers_detected: Vec<String>,
    pub native_libraries: Vec<String>,
    pub dynamic_code_loading: Vec<String>,
    pub signer_sha256s: Vec<String>,
    pub signer_changed_from_baseline: bool,
}

/// Virtual file entry used for recursive repository or folder scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualEntry {
    pub path: String,
    pub data: Vec<u8>,
}

/// Complete structured analysis result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub target_name: String,
    pub verdict: Verdict,
    pub reasons: Vec<String>,
    pub detected_type: ContentKind,
    pub sha256: String,
    pub blake3: String,
    pub size_bytes: u64,
    pub entropy: f64,
    pub findings: Vec<Finding>,
    pub binary_info: Option<BinaryInspection>,
    pub android_info: Option<AndroidPackageReport>,
    pub truncated_reason: Option<String>,
    pub engine_profile: EngineProfile,
    pub origin_hint: Option<String>,
    pub build_files_detected: Vec<String>,
}
