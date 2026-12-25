#![forbid(unsafe_code)]

//! Core static analyzer for VibeGuard.

pub mod archive;
pub mod magic;
pub mod parsers;
pub mod repo;
pub mod shortcut;
pub mod types;
pub mod url_scan;
pub mod yara_engine;

use std::collections::HashSet;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::File;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{BufReader, Read};
use std::io::Cursor;
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::types::{
    BinaryInspection, ContentKind, EngineProfile, Finding, ScanLimits, ScanReport, Severity,
    Verdict, VirtualEntry,
};

/// Main VibeGuard static analysis engine.
pub struct Scanner {
    profile: EngineProfile,
    limits: ScanLimits,
    yara: yara_engine::YaraScanner,
}

impl Scanner {
    /// Creates a scanner initialized with the built-in YARA-X ruleset.
    pub fn new(profile: EngineProfile, limits: ScanLimits) -> Result<Self, String> {
        let yara = yara_engine::YaraScanner::with_builtin_rules()?;
        Ok(Self {
            profile,
            limits,
            yara,
        })
    }

    /// Creates a scanner with additional user-supplied YARA rules appended.
    pub fn with_extra_rules(
        profile: EngineProfile,
        limits: ScanLimits,
        extra_rules: &str,
    ) -> Result<Self, String> {
        let yara = yara_engine::YaraScanner::with_extra_rules(extra_rules)?;
        Ok(Self {
            profile,
            limits,
            yara,
        })
    }

    /// Scans a disk file of arbitrary size cleanly using buffered streaming hashes for very large binaries.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn scan_file_path(
        &self,
        name: &str,
        path: &Path,
        origin_hint: Option<String>,
        previous_signers: &[String],
    ) -> Result<ScanReport, String> {
        let meta = std::fs::metadata(path)
            .map_err(|err| format!("Failed inspecting '{}': {err}", path.display()))?;
        const DIRECT_READ_THRESHOLD: u64 = 512 * 1024 * 1024;
        if meta.len() <= DIRECT_READ_THRESHOLD && (meta.len() as usize) <= self.limits.max_file_bytes {
            let bytes = std::fs::read(path)
                .map_err(|err| format!("Failed reading '{}': {err}", path.display()))?;
            return Ok(self.scan_bytes(name, &bytes, origin_hint, previous_signers));
        }

        // Very large binaries (> 512 MiB): stream full-file SHA-256 and BLAKE3, parse header slice,
        // and scan via YARA-X file scanner so huge installers/ISOs never fail on size caps.
        let file = File::open(path)
            .map_err(|err| format!("Failed opening '{}': {err}", path.display()))?;
        let mut reader = BufReader::with_capacity(1024 * 1024, file);
        let mut sha_hasher = Sha256::new();
        let mut blake_hasher = blake3::Hasher::new();
        let mut prefix = Vec::with_capacity(64 * 1024 * 1024);
        let mut chunk = vec![0u8; 1024 * 1024];
        loop {
            let read_n = reader
                .read(&mut chunk)
                .map_err(|err| format!("Failed streaming '{}': {err}", path.display()))?;
            if read_n == 0 {
                break;
            }
            let slice = &chunk[..read_n];
            sha_hasher.update(slice);
            blake_hasher.update(slice);
            if prefix.len() < 64 * 1024 * 1024 {
                let take = (64 * 1024 * 1024 - prefix.len()).min(read_n);
                prefix.extend_from_slice(&slice[..take]);
            }
        }
        let sha256 = hex::encode(sha_hasher.finalize());
        let blake3 = blake_hasher.finalize().to_hex().to_string();
        let detected_type = magic::detect_content_kind(name, &prefix);
        let entropy = parsers::shannon_entropy(&prefix);
        let mut findings = Vec::new();
        let mut truncated_reason = None;
        if let Err(err) = self.yara.scan_file(name, path, &mut findings) {
            truncated_reason = Some(format!("Rule scan error: {err}"));
        }
        let binary_info = if matches!(
            detected_type,
            ContentKind::WindowsPe
                | ContentKind::LinuxElf
                | ContentKind::LinuxAppImage
                | ContentKind::MacOsMachO
        ) {
            Some(parsers::inspect_native_binary(
                name,
                &prefix,
                detected_type,
                entropy,
                &mut findings,
            ))
        } else {
            None
        };
        let (verdict, reasons) =
            compute_verdict(&findings, truncated_reason.as_deref(), detected_type);
        Ok(ScanReport {
            target_name: name.to_string(),
            verdict,
            reasons,
            detected_type,
            sha256,
            blake3,
            size_bytes: meta.len(),
            entropy,
            findings,
            binary_info,
            android_info: None,
            truncated_reason,
            engine_profile: self.profile,
            origin_hint,
            build_files_detected: Vec::new(),
        })
    }

    /// Inspects an HTTP/HTTPS URL statically for deception and dangerous download patterns.
    pub fn scan_url(&self, raw_url: &str) -> Result<ScanReport, String> {
        url_scan::inspect_web_url(raw_url, self.profile)
    }

    /// Scans an in-memory file or container without executing it.
    pub fn scan_bytes(
        &self,
        name: &str,
        data: &[u8],
        origin_hint: Option<String>,
        previous_signers: &[String],
    ) -> ScanReport {
        let mut findings: Vec<Finding> = Vec::new();
        let mut truncated_reason: Option<String> = None;

        if data.len() > self.limits.max_file_bytes {
            truncated_reason = Some(format!(
                "File size ({} bytes) exceeded scan cap ({} bytes)",
                data.len(),
                self.limits.max_file_bytes
            ));
            findings.push(Finding {
                id: "LIMIT_FILE_SIZE".to_string(),
                severity: Severity::Info,
                category: "limits".to_string(),
                title: "Input exceeded scan size limit".to_string(),
                detail: truncated_reason.clone().unwrap_or_default(),
                path: name.to_string(),
            });
            return self.finalize_report(
                name,
                data,
                ContentKind::UnknownBinary,
                None,
                None,
                findings,
                truncated_reason,
                origin_hint,
                Vec::new(),
            );
        }

        let detected_type = magic::detect_content_kind(name, data);
        let entropy = parsers::shannon_entropy(data);

        check_eicar_spec(name, data, &mut findings);
        if let Err(err) = self.yara.scan_slice(name, data, &mut findings) {
            truncated_reason = Some(format!("Rule scan error: {err}"));
        }

        let mut binary_info: Option<BinaryInspection> = None;
        let mut android_info = None;
        let mut build_files_detected: Vec<String> = Vec::new();

        match detected_type {
            ContentKind::WindowsPe
            | ContentKind::LinuxElf
            | ContentKind::LinuxAppImage
            | ContentKind::MacOsMachO => {
                binary_info = Some(parsers::inspect_native_binary(
                    name,
                    data,
                    detected_type,
                    entropy,
                    &mut findings,
                ));
            }
            ContentKind::AndroidApk
            | ContentKind::AndroidAab
            | ContentKind::AndroidApks
            | ContentKind::AndroidXapk => {
                android_info = Some(parsers::inspect_android_package(
                    name,
                    data,
                    previous_signers,
                    &self.limits,
                    &mut findings,
                    &mut truncated_reason,
                ));
            }
            ContentKind::IosIpa => {
                parsers::inspect_ios_ipa(name, data, &self.limits, &mut findings, &mut truncated_reason);
            }
            ContentKind::Script | ContentKind::MacroDocument | ContentKind::BrowserExtension => {
                repo::inspect_script_or_manifest(name, data, detected_type, &mut findings);
            }
            ContentKind::Shortcut => {
                shortcut::inspect_shortcut(name, data, &mut findings);
            }
            ContentKind::Archive
            | ContentKind::LinuxDeb
            | ContentKind::MacOsPkg
            | ContentKind::MacOsDmg => {
                let mut visited = 0usize;
                let mut total_bytes = 0usize;
                archive::inspect_container(
                    name,
                    data,
                    detected_type,
                    0,
                    &self.limits,
                    &self.yara,
                    &mut visited,
                    &mut total_bytes,
                    &mut findings,
                    &mut truncated_reason,
                    &mut build_files_detected,
                );
            }
            _ => {
                repo::inspect_text_secrets_if_utf8(name, data, &mut findings);
            }
        }

        self.finalize_report(
            name,
            data,
            detected_type,
            binary_info,
            android_info,
            findings,
            truncated_reason,
            origin_hint,
            build_files_detected,
        )
    }

    /// Recursively scans an in-memory directory or repository tree.
    pub fn scan_virtual_tree(
        &self,
        root_name: &str,
        entries: &[VirtualEntry],
        origin_hint: Option<String>,
    ) -> ScanReport {
        let mut findings: Vec<Finding> = Vec::new();
        let mut truncated_reason: Option<String> = None;
        let mut total_bytes = 0usize;
        let mut build_files_detected: Vec<String> = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();

        for (idx, entry) in entries.iter().enumerate() {
            if idx >= self.limits.max_archive_entries {
                truncated_reason = Some(format!(
                    "Entry count exceeded cap ({})",
                    self.limits.max_archive_entries
                ));
                break;
            }
            if !seen_paths.insert(entry.path.clone()) {
                continue;
            }
            total_bytes = total_bytes.saturating_add(entry.data.len());
            if total_bytes > self.limits.max_decompressed_bytes {
                truncated_reason = Some(format!(
                    "Tree byte budget exceeded ({} bytes)",
                    self.limits.max_decompressed_bytes
                ));
                break;
            }

            repo::inspect_repo_entry(entry, &mut findings, &mut build_files_detected);
            check_eicar_spec(&entry.path, &entry.data, &mut findings);
            if !repo::is_non_executable_doc(&entry.path)
                && let Err(err) = self.yara.scan_slice(&entry.path, &entry.data, &mut findings)
            {
                truncated_reason = Some(format!("Rule scan error on {}: {err}", entry.path));
            }
        }

        if !build_files_detected.is_empty() {
            findings.push(Finding {
                id: "REPO_BUILD_SANDBOX_RECOMMENDED".to_string(),
                severity: Severity::Low,
                category: "build".to_string(),
                title: "Build or install scripts detected".to_string(),
                detail: format!(
                    "Found {} build or CI files ({}). Build only inside a sandbox.",
                    build_files_detected.len(),
                    build_files_detected.join(", ")
                ),
                path: root_name.to_string(),
            });
        }

        let summary_bytes = format!("{root_name}:{}", entries.len()).into_bytes();
        self.finalize_report(
            root_name,
            &summary_bytes,
            ContentKind::SourceRepo,
            None,
            None,
            findings,
            truncated_reason,
            origin_hint,
            build_files_detected,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_report(
        &self,
        name: &str,
        data: &[u8],
        detected_type: ContentKind,
        binary_info: Option<BinaryInspection>,
        android_info: Option<crate::types::AndroidPackageReport>,
        findings: Vec<Finding>,
        truncated_reason: Option<String>,
        origin_hint: Option<String>,
        build_files_detected: Vec<String>,
    ) -> ScanReport {
        let mut sha_hasher = Sha256::new();
        sha_hasher.update(data);
        let sha256 = hex::encode(sha_hasher.finalize());
        let blake3 = blake3::hash(data).to_hex().to_string();
        let entropy = parsers::shannon_entropy(data);

        let (verdict, reasons) = compute_verdict(&findings, truncated_reason.as_deref(), detected_type);
        let _ = Cursor::new(data);

        ScanReport {
            target_name: name.to_string(),
            verdict,
            reasons,
            detected_type,
            sha256,
            blake3,
            size_bytes: data.len() as u64,
            entropy,
            findings,
            binary_info,
            android_info,
            truncated_reason,
            engine_profile: self.profile,
            origin_hint,
            build_files_detected,
        }
    }
}

fn compute_verdict(
    findings: &[Finding],
    truncated_reason: Option<&str>,
    detected_type: ContentKind,
) -> (Verdict, Vec<String>) {
    let mut reasons: Vec<String> = Vec::new();
    let has_malicious = findings.iter().any(|f| f.severity == Severity::Malicious);
    let has_suspicious = findings
        .iter()
        .any(|f| matches!(f.severity, Severity::High | Severity::Medium));

    for finding in findings.iter().take(6) {
        reasons.push(format!("{}: {}", finding.title, finding.detail));
    }

    if has_malicious {
        return (Verdict::KnownMalicious, reasons);
    }
    if has_suspicious {
        return (Verdict::Suspicious, reasons);
    }
    if let Some(reason) = truncated_reason {
        if reasons.is_empty() {
            reasons.push(reason.to_string());
        }
        return (Verdict::NotFullyChecked, reasons);
    }
    if matches!(
        detected_type,
        ContentKind::MacOsDmg | ContentKind::DiskImage | ContentKind::LinuxSnap | ContentKind::LinuxFlatpak
    ) {
        reasons.push("Container metadata checked; full inner filesystem requires mounting inside a sandbox.".to_string());
        return (Verdict::NotFullyChecked, reasons);
    }
    if reasons.is_empty() {
        reasons.push("No matching malicious signatures or suspicious heuristics found in checked bytes.".to_string());
    }
    (Verdict::NoThreatsFound, reasons)
}

/// Checks the official EICAR Anti-Virus Test File SHA-256 specification (<= 128 bytes with optional trailing whitespace).
pub(crate) fn check_eicar_spec(path: &str, data: &[u8], findings: &mut Vec<Finding>) {
    const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    if data.len() > 128 || data.len() < 68 {
        return;
    }
    let mut trimmed = data;
    while let Some(&last) = trimmed.last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n' | 0x1a) {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    if trimmed.len() != 68 {
        return;
    }
    let digest = hex::encode(Sha256::digest(trimmed));
    if digest == EICAR_SHA256 {
        findings.push(Finding {
            id: "EICAR_STANDARD_TEST_FILE".to_string(),
            severity: Severity::Malicious,
            category: "signature".to_string(),
            title: "Standard EICAR antivirus test file".to_string(),
            detail: format!("Matched EICAR SHA-256 test specification in {path}."),
            path: path.to_string(),
        });
    }
}
