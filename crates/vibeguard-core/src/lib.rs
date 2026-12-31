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
    BinaryInspection, ContentKind, EngineProfile, Finding, ScanLimits, ScanReport,
    ScanToolConfig, Severity, ToolCheckResult, Verdict, VirtualEntry,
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

    /// Scans a disk file of arbitrary size cleanly using default Medium settings.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn scan_file_path(
        &self,
        name: &str,
        path: &Path,
        origin_hint: Option<String>,
        previous_signers: &[String],
    ) -> Result<ScanReport, String> {
        self.scan_file_path_with_config(
            name,
            path,
            origin_hint,
            previous_signers,
            &ScanToolConfig::default(),
        )
    }

    /// Scans a disk file of arbitrary size cleanly using configurable checks and buffered streaming hashes.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn scan_file_path_with_config(
        &self,
        name: &str,
        path: &Path,
        origin_hint: Option<String>,
        previous_signers: &[String],
        config: &ScanToolConfig,
    ) -> Result<ScanReport, String> {
        let meta = std::fs::metadata(path)
            .map_err(|err| format!("Failed inspecting '{}': {err}", path.display()))?;
        const DIRECT_READ_THRESHOLD: u64 = 512 * 1024 * 1024;
        if meta.len() <= DIRECT_READ_THRESHOLD && (meta.len() as usize) <= self.limits.max_file_bytes {
            let bytes = std::fs::read(path)
                .map_err(|err| format!("Failed reading '{}': {err}", path.display()))?;
            return Ok(self.scan_bytes_with_config(
                name,
                &bytes,
                origin_hint,
                previous_signers,
                config,
            ));
        }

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
        check_disguised_extension(name, &mut findings);
        check_spoofed_document_payload(name, detected_type, &mut findings);
        check_trojan_bidi(name, &prefix, &mut findings);
        let mut truncated_reason = None;
        let mut tool_checks = Vec::new();
        if config.use_yara {
            let before = findings.len();
            match self.yara.scan_file(name, path, &mut findings) {
                Ok(()) => tool_checks.push(ToolCheckResult {
                    id: "yara_x".to_string(),
                    label: "Malware Pattern Rules (YARA-X)".to_string(),
                    description: "Searches for known harmful script and dropper patterns.".to_string(),
                    status: if findings.len() > before { "flagged" } else { "clean" }.to_string(),
                    summary: if findings.len() > before {
                        format!("Matched {} rule(s).", findings.len() - before)
                    } else {
                        "No known malware patterns matched.".to_string()
                    },
                }),
                Err(err) => {
                    truncated_reason = Some(format!("Rule scan error: {err}"));
                    tool_checks.push(ToolCheckResult {
                        id: "yara_x".to_string(),
                        label: "Malware Pattern Rules (YARA-X)".to_string(),
                        description: "Searches for known harmful script and dropper patterns.".to_string(),
                        status: "warning".to_string(),
                        summary: format!("Rule engine error: {err}"),
                    });
                }
            }
        }
        let binary_info = if config.use_binary_audit
            && matches!(
                detected_type,
                ContentKind::WindowsPe
                    | ContentKind::LinuxElf
                    | ContentKind::LinuxAppImage
                    | ContentKind::MacOsMachO
            ) {
            let before = findings.len();
            let info = Some(parsers::inspect_native_binary(
                name,
                &prefix,
                detected_type,
                entropy,
                &mut findings,
            ));
            tool_checks.push(ToolCheckResult {
                id: "binary_audit".to_string(),
                label: "App Structure & Tamper Check".to_string(),
                description: "Inspects program headers, risky system calls, and packing.".to_string(),
                status: if findings.len() > before { "warning" } else { "clean" }.to_string(),
                summary: if findings.len() > before {
                    format!("Noted {} structural finding(s).", findings.len() - before)
                } else {
                    "Program headers and structure look normal.".to_string()
                },
            });
            info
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
            tool_checks,
        })
    }

    /// Inspects an HTTP/HTTPS URL statically for deception and dangerous download patterns.
    pub fn scan_url(&self, raw_url: &str) -> Result<ScanReport, String> {
        url_scan::inspect_web_url(raw_url, self.profile)
    }

    /// Scans an in-memory file or container using default Medium checks without executing it.
    pub fn scan_bytes(
        &self,
        name: &str,
        data: &[u8],
        origin_hint: Option<String>,
        previous_signers: &[String],
    ) -> ScanReport {
        self.scan_bytes_with_config(
            name,
            data,
            origin_hint,
            previous_signers,
            &ScanToolConfig::default(),
        )
    }

    /// Scans an in-memory file or container using configurable engines without executing it.
    pub fn scan_bytes_with_config(
        &self,
        name: &str,
        data: &[u8],
        origin_hint: Option<String>,
        previous_signers: &[String],
        config: &ScanToolConfig,
    ) -> ScanReport {
        let mut findings: Vec<Finding> = Vec::new();
        let mut truncated_reason: Option<String> = None;
        let mut tool_checks: Vec<ToolCheckResult> = Vec::new();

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
                tool_checks,
            );
        }

        let detected_type = magic::detect_content_kind(name, data);
        let entropy = parsers::shannon_entropy(data);

        check_disguised_extension(name, &mut findings);
        check_spoofed_document_payload(name, detected_type, &mut findings);
        check_trojan_bidi(name, data, &mut findings);
        check_eicar_spec(name, data, &mut findings);
        if config.use_yara {
            let before = findings.len();
            match self.yara.scan_slice(name, data, &mut findings) {
                Ok(()) => tool_checks.push(ToolCheckResult {
                    id: "yara_x".to_string(),
                    label: "Malware Pattern Rules (YARA-X)".to_string(),
                    description: "Searches for known harmful script and dropper patterns.".to_string(),
                    status: if findings.len() > before { "flagged" } else { "clean" }.to_string(),
                    summary: if findings.len() > before {
                        format!("Matched {} rule(s).", findings.len() - before)
                    } else {
                        "No known malware patterns matched.".to_string()
                    },
                }),
                Err(err) => {
                    truncated_reason = Some(format!("Rule scan error: {err}"));
                    tool_checks.push(ToolCheckResult {
                        id: "yara_x".to_string(),
                        label: "Malware Pattern Rules (YARA-X)".to_string(),
                        description: "Searches for known harmful script and dropper patterns.".to_string(),
                        status: "warning".to_string(),
                        summary: format!("Rule engine error: {err}"),
                    });
                }
            }
        }

        let mut binary_info: Option<BinaryInspection> = None;
        let mut android_info = None;
        let mut build_files_detected: Vec<String> = Vec::new();

        match detected_type {
            ContentKind::WindowsPe
            | ContentKind::LinuxElf
            | ContentKind::LinuxAppImage
            | ContentKind::MacOsMachO => {
                if config.use_binary_audit {
                    let before = findings.len();
                    binary_info = Some(parsers::inspect_native_binary(
                        name,
                        data,
                        detected_type,
                        entropy,
                        &mut findings,
                    ));
                    tool_checks.push(ToolCheckResult {
                        id: "binary_audit".to_string(),
                        label: "App Structure & Tamper Check".to_string(),
                        description: "Inspects executable headers, risky system calls, and packing.".to_string(),
                        status: if findings.len() > before { "warning" } else { "clean" }.to_string(),
                        summary: if findings.len() > before {
                            format!("Noted {} structural check(s).", findings.len() - before)
                        } else {
                            "Program headers and structure look normal.".to_string()
                        },
                    });
                }
            }
            ContentKind::AndroidApk
            | ContentKind::AndroidAab
            | ContentKind::AndroidApks
            | ContentKind::AndroidXapk => {
                if config.use_binary_audit || config.use_archive_unpack {
                    let before = findings.len();
                    android_info = Some(parsers::inspect_android_package(
                        name,
                        data,
                        previous_signers,
                        &self.limits,
                        &mut findings,
                        &mut truncated_reason,
                    ));
                    tool_checks.push(ToolCheckResult {
                        id: "binary_audit".to_string(),
                        label: "Android App Permission & Signer Audit".to_string(),
                        description: "Checks Android manifest permissions, trackers, and signing keys.".to_string(),
                        status: if findings.len() > before { "warning" } else { "clean" }.to_string(),
                        summary: if findings.len() > before {
                            format!("Found {} Android warning(s).", findings.len() - before)
                        } else {
                            "No dangerous Android permissions or signer changes found.".to_string()
                        },
                    });
                }
            }
            ContentKind::IosIpa => {
                if config.use_archive_unpack {
                    parsers::inspect_ios_ipa(
                        name,
                        data,
                        &self.limits,
                        &mut findings,
                        &mut truncated_reason,
                    );
                }
            }
            ContentKind::Script | ContentKind::MacroDocument | ContentKind::BrowserExtension => {
                if config.use_secret_audit {
                    let before = findings.len();
                    repo::inspect_script_or_manifest(name, data, detected_type, &mut findings);
                    tool_checks.push(ToolCheckResult {
                        id: "secret_audit".to_string(),
                        label: "Script, Macro & Token Check".to_string(),
                        description: "Looks for hidden commands, macros, and leaked credentials.".to_string(),
                        status: if findings.len() > before { "warning" } else { "clean" }.to_string(),
                        summary: if findings.len() > before {
                            format!("Flagged {} script or token warning(s).", findings.len() - before)
                        } else {
                            "No suspicious scripts or exposed tokens found.".to_string()
                        },
                    });
                }
            }
            ContentKind::Shortcut => {
                shortcut::inspect_shortcut(name, data, &mut findings);
            }
            ContentKind::Archive
            | ContentKind::LinuxDeb
            | ContentKind::MacOsPkg
            | ContentKind::MacOsDmg => {
                if config.use_archive_unpack {
                    let before = findings.len();
                    let mut budget = archive::ArchiveBudget::new();
                    archive::inspect_container(
                        name,
                        data,
                        detected_type,
                        0,
                        &self.limits,
                        config.use_yara.then_some(&self.yara),
                        &mut budget,
                        &mut findings,
                        &mut truncated_reason,
                        &mut build_files_detected,
                    );
                    tool_checks.push(ToolCheckResult {
                        id: "archive_unpack".to_string(),
                        label: "Archive & Installer Unpacker".to_string(),
                        description: "Safely opens ZIP, TAR, and package containers without running them.".to_string(),
                        status: if findings.len() > before || truncated_reason.is_some() { "warning" } else { "clean" }.to_string(),
                        summary: format!("Inspected {} nested item(s).", budget.visited),
                    });
                } else {
                    truncated_reason.get_or_insert_with(|| {
                        "Archive unpacking was turned off in custom scan settings.".to_string()
                    });
                    tool_checks.push(ToolCheckResult {
                        id: "archive_unpack".to_string(),
                        label: "Archive & Installer Unpacker".to_string(),
                        description: "Safely opens ZIP, TAR, and package containers without running them.".to_string(),
                        status: "skipped".to_string(),
                        summary: "Turned off in Quick or Custom scan settings.".to_string(),
                    });
                }
            }
            _ => {
                if config.use_secret_audit {
                    repo::inspect_text_secrets_if_utf8(name, data, &mut findings);
                }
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
            tool_checks,
        )
    }

    /// Recursively scans an in-memory directory or repository tree using default Medium settings.
    pub fn scan_virtual_tree(
        &self,
        root_name: &str,
        entries: &[VirtualEntry],
        origin_hint: Option<String>,
    ) -> ScanReport {
        self.scan_virtual_tree_with_config(root_name, entries, origin_hint, &ScanToolConfig::default())
    }

    /// Recursively scans an in-memory directory or repository tree with configurable checks.
    pub fn scan_virtual_tree_with_config(
        &self,
        root_name: &str,
        entries: &[VirtualEntry],
        origin_hint: Option<String>,
        config: &ScanToolConfig,
    ) -> ScanReport {
        let mut findings: Vec<Finding> = Vec::new();
        let mut truncated_reason: Option<String> = None;
        let mut budget = archive::ArchiveBudget::new();
        let mut build_files_detected: Vec<String> = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();
        let mut tool_checks: Vec<ToolCheckResult> = Vec::new();
        let mut archives_checked = 0usize;
        let mut archive_findings = 0usize;

        for entry in entries {
            if budget.expired() {
                truncated_reason = Some("Folder scan time limit reached.".to_string());
                break;
            }
            if budget.visited >= self.limits.max_archive_entries {
                truncated_reason = Some(format!("Folder entry limit ({}) reached.", self.limits.max_archive_entries));
                break;
            }
            budget.visited += 1;
            if !seen_paths.insert(entry.path.clone()) {
                continue;
            }
            if entry.data.len() > self.limits.max_file_bytes {
                truncated_reason = Some(format!("File scan size limit exceeded at {}.", entry.path));
                continue;
            }
            budget.total_bytes = budget.total_bytes.saturating_add(entry.data.len());
            if budget.total_bytes > self.limits.max_decompressed_bytes {
                truncated_reason = Some(format!(
                    "Tree byte budget exceeded ({} bytes)",
                    self.limits.max_decompressed_bytes
                ));
                break;
            }

            if config.use_secret_audit {
                repo::inspect_repo_entry(entry, &mut findings, &mut build_files_detected);
            }
            let entry_kind = magic::detect_content_kind(&entry.path, &entry.data);
            check_disguised_extension(&entry.path, &mut findings);
            check_spoofed_document_payload(&entry.path, entry_kind, &mut findings);
            check_trojan_bidi(&entry.path, &entry.data, &mut findings);
            check_eicar_spec(&entry.path, &entry.data, &mut findings);
            if config.use_yara
                && !repo::is_non_executable_doc(&entry.path)
                && !repo::is_test_source_path(&entry.path)
                && let Err(err) = self.yara.scan_slice(&entry.path, &entry.data, &mut findings)
            {
                truncated_reason = Some(format!("Rule scan error on {}: {err}", entry.path));
            }
            if matches!(entry_kind, ContentKind::Archive | ContentKind::LinuxDeb | ContentKind::MacOsPkg | ContentKind::MacOsDmg) {
                if config.use_archive_unpack {
                    archives_checked += 1;
                    let before = findings.len();
                    archive::inspect_container(
                        &entry.path, &entry.data, entry_kind, 0, &self.limits,
                        config.use_yara.then_some(&self.yara), &mut budget, &mut findings,
                        &mut truncated_reason, &mut build_files_detected,
                    );
                    archive_findings += findings.len() - before;
                } else {
                    truncated_reason.get_or_insert_with(|| "Folder archives were not unpacked at this scan depth.".to_string());
                }
            }
        }

        if archives_checked > 0 {
            tool_checks.push(ToolCheckResult {
                id: "archive_unpack".to_string(),
                label: "Archive & Installer Unpacker".to_string(),
                description: "Inspects archives found in the folder without running their contents.".to_string(),
                status: if archive_findings > 0 || truncated_reason.is_some() { "warning" } else { "clean" }.to_string(),
                summary: format!("Checked {archives_checked} archive(s)."),
            });
        }
        if config.use_yara {
            tool_checks.push(ToolCheckResult {
                id: "yara_x".to_string(),
                label: "Malware Pattern Rules (YARA-X)".to_string(),
                description: "Scanned folder files for harmful script and dropper signatures.".to_string(),
                status: if findings.iter().any(|f| f.id.starts_with("YARA_") || f.id == "EICAR_STANDARD_TEST_FILE") {
                    "flagged"
                } else {
                    "clean"
                }
                .to_string(),
                summary: format!("Checked {} file(s).", seen_paths.len()),
            });
        }
        if config.use_secret_audit {
            tool_checks.push(ToolCheckResult {
                id: "secret_audit".to_string(),
                label: "Build Script, Hook & Secret Audit".to_string(),
                description: "Inspects install hooks, CI scripts, and accidentally exposed credentials.".to_string(),
                status: if findings.iter().any(|f| matches!(f.category.as_str(), "secrets" | "install_hook" | "script")) {
                    "warning"
                } else {
                    "clean"
                }
                .to_string(),
                summary: format!("Reviewed {} file(s) for install hooks & keys.", seen_paths.len()),
            });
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
            tool_checks,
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
        tool_checks: Vec<ToolCheckResult>,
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
            tool_checks,
        }
    }
}

/// Recomputes overall verdict & summary reasons after external checks append findings.
pub fn recompute_report_verdict(report: &mut ScanReport) {
    let (verdict, reasons) = compute_verdict(
        &report.findings,
        report.truncated_reason.as_deref(),
        report.detected_type,
    );
    report.verdict = verdict;
    report.reasons = reasons;
}

pub(crate) fn check_disguised_extension(path: &str, findings: &mut Vec<Finding>) {
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let lower_name = file_name.to_ascii_lowercase();
    let double_ext_pairs = [
        ".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe", ".txt.exe",
        ".pdf.scr", ".zip.exe", ".pdf.bat", ".pdf.ps1",
    ];
    if double_ext_pairs.iter().any(|suffix| lower_name.ends_with(suffix)) {
        findings.push(Finding {
            id: "DISGUISED_DOUBLE_EXTENSION".to_string(),
            severity: Severity::High,
            category: "deception".to_string(),
            title: "Filename disguises a runnable program as a safe document".to_string(),
            detail: format!("'{file_name}' hides a program extension behind a normal document extension."),
            path: path.to_string(),
        });
    }
}

pub(crate) fn check_spoofed_document_payload(
    path: &str,
    detected_type: ContentKind,
    findings: &mut Vec<Finding>,
) {
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let lower_name = file_name.to_ascii_lowercase();
    let passive_extensions = [
        ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg", ".mp3", ".mp4",
        ".wav", ".flac", ".ogg", ".txt", ".csv", ".tsv", ".json", ".xml", ".md", ".docx",
        ".xlsx", ".pptx", ".odt", ".ods", ".rtf",
    ];
    let claims_passive_file = passive_extensions.iter().any(|ext| lower_name.ends_with(ext));
    let is_native_or_package = matches!(
        detected_type,
        ContentKind::WindowsPe
            | ContentKind::WindowsMsi
            | ContentKind::LinuxElf
            | ContentKind::LinuxAppImage
            | ContentKind::MacOsMachO
            | ContentKind::AndroidApk
    );
    if claims_passive_file && is_native_or_package {
        findings.push(Finding {
            id: "SPOOFED_EXECUTABLE_AS_DOC".to_string(),
            severity: Severity::High,
            category: "deception".to_string(),
            title: "Executable program disguised with a document or media extension".to_string(),
            detail: format!(
                "'{file_name}' has a passive document/media extension, but its raw bytes are actually {detected_type:?}."
            ),
            path: path.to_string(),
        });
    }
}

pub(crate) fn check_trojan_bidi(path: &str, data: &[u8], findings: &mut Vec<Finding>) {
    let is_bidi = |ch: char| matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    if path.chars().any(is_bidi) {
        findings.push(Finding {
            id: "TROJAN_BIDI_OVERRIDE".to_string(),
            severity: Severity::High,
            category: "deception".to_string(),
            title: "Hidden right-to-left filename override character detected".to_string(),
            detail: format!(
                "Filename '{path}' uses invisible Unicode direction characters commonly abused to visually reverse '.exe' into '.pdf'."
            ),
            path: path.to_string(),
        });
        return;
    }
    if data.len() <= 2 * 1024 * 1024
        && !repo::is_test_source_path(path)
        && let Ok(text) = std::str::from_utf8(data)
        && text.chars().any(is_bidi)
    {
        findings.push(Finding {
            id: "TROJAN_BIDI_OVERRIDE".to_string(),
            severity: Severity::High,
            category: "deception".to_string(),
            title: "Trojan Source hidden Unicode direction character detected".to_string(),
            detail: format!(
                "Text content in '{path}' contains invisible Unicode bidi overrides that can reorder code differently from what editors display."
            ),
            path: path.to_string(),
        });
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
