use std::io::{Cursor, Read};

use flate2::read::GzDecoder;
use tar::Archive as TarArchive;
use web_time::{Duration, Instant};
use zip::ZipArchive;

use crate::magic;
use crate::parsers;
use crate::repo;
use crate::shortcut;
use crate::types::{ContentKind, Finding, ScanLimits, Severity};
use crate::yara_engine::YaraScanner;

const MAX_EXPANSION_RATIO: usize = 200;

pub(crate) struct ArchiveBudget {
    pub(crate) visited: usize,
    pub(crate) total_bytes: usize,
    deadline: Instant,
}

impl ArchiveBudget {
    pub(crate) fn new() -> Self {
        Self { visited: 0, total_bytes: 0, deadline: Instant::now() + Duration::from_secs(15) }
    }

    pub(crate) fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    fn visit(&mut self, limits: &ScanLimits, truncated: &mut Option<String>) -> bool {
        if self.expired() {
            *truncated = Some("Archive inspection time limit reached.".to_string());
        } else if self.visited >= limits.max_archive_entries {
            *truncated = Some(format!("Archive entry limit ({}) reached.", limits.max_archive_entries));
        } else {
            self.visited += 1;
            return true;
        }
        false
    }
}

/// Recursively inspects ZIP, TAR/GZIP, DEB (`ar`), and DMG/PKG containers within strict bounds.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect_container(
    container_path: &str,
    data: &[u8],
    kind: ContentKind,
    depth: usize,
    limits: &ScanLimits,
    yara: Option<&YaraScanner>,
    budget: &mut ArchiveBudget,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
    build_files: &mut Vec<String>,
) {
    if budget.expired() {
        *truncated_reason = Some("Archive inspection time limit reached.".to_string());
        return;
    }
    if depth >= limits.max_depth {
        *truncated_reason = Some(format!(
            "Archive recursion depth reached limit ({}) at {container_path}",
            limits.max_depth
        ));
        return;
    }

    match kind {
        ContentKind::Archive | ContentKind::MacOsAppBundle => {
            if data.starts_with(b"PK\x03\x04") {
                inspect_zip(
                    container_path,
                    data,
                    depth,
                    limits,
                    yara,
                    budget,
                    findings,
                    truncated_reason,
                    build_files,
                );
            } else if data.starts_with(&[0x1f, 0x8b]) {
                let mut decoder = GzDecoder::new(Cursor::new(data));
                let mut decompressed = Vec::new();
                if read_bounded(
                    &mut decoder,
                    limits.max_decompressed_bytes.saturating_sub(budget.total_bytes)
                        .min(data.len().saturating_mul(MAX_EXPANSION_RATIO)),
                    &mut decompressed,
                    budget,
                )
                .is_err()
                {
                    *truncated_reason = Some("Gzip stream exceeded decompression budget.".to_string());
                    return;
                }
                budget.total_bytes = budget.total_bytes.saturating_add(decompressed.len());
                inspect_tar(
                    container_path,
                    &decompressed,
                    depth + 1,
                    limits,
                    yara,
                    budget,
                    findings,
                    truncated_reason,
                    build_files,
                );
            } else if data.len() >= 265 && &data[257..262] == b"ustar" {
                inspect_tar(
                    container_path,
                    data,
                    depth,
                    limits,
                    yara,
                    budget,
                    findings,
                    truncated_reason,
                    build_files,
                );
            }
        }
        ContentKind::LinuxDeb => {
            inspect_deb(
                container_path,
                data,
                depth,
                limits,
                yara,
                budget,
                findings,
                truncated_reason,
                build_files,
            );
        }
        ContentKind::MacOsPkg => {
            findings.push(Finding {
                id: "MAC_PKG_INSPECTED".to_string(),
                severity: Severity::Info,
                category: "container".to_string(),
                title: "macOS XAR/PKG header verified".to_string(),
                detail: "XAR package container detected; inner payloads require sandboxed extraction.".to_string(),
                path: container_path.to_string(),
            });
            *truncated_reason = Some("XAR/PKG inner CPIO payload was not expanded.".to_string());
        }
        ContentKind::MacOsDmg => {
            findings.push(Finding {
                id: "MAC_DMG_INSPECTED".to_string(),
                severity: Severity::Info,
                category: "container".to_string(),
                title: "macOS UDIF DMG image detected".to_string(),
                detail: "DMG disk image headers scanned; filesystem payload requires sandbox mount.".to_string(),
                path: container_path.to_string(),
            });
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_zip(
    container_path: &str,
    data: &[u8],
    depth: usize,
    limits: &ScanLimits,
    yara: Option<&YaraScanner>,
    budget: &mut ArchiveBudget,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
    build_files: &mut Vec<String>,
) {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(data)) else {
        *truncated_reason = Some(format!("Malformed ZIP archive: {container_path}"));
        return;
    };

    for idx in 0..archive.len() {
        if !budget.visit(limits, truncated_reason) {
            break;
        }

        let Ok(mut entry) = archive.by_index(idx) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let Ok(entry_cow) = entry.name() else {
            continue;
        };
        let entry_name = entry_cow.into_owned();
        if has_traversal(&entry_name) {
            findings.push(Finding {
                id: "ARCHIVE_PATH_TRAVERSAL".to_string(),
                severity: Severity::High,
                category: "archive".to_string(),
                title: "Zip-slip path traversal entry".to_string(),
                detail: format!("Archive entry uses unsafe path `{entry_name}`."),
                path: format!("{container_path}!/{entry_name}"),
            });
        }

        let remaining = limits.max_decompressed_bytes.saturating_sub(budget.total_bytes);
        let compressed = usize::try_from(entry.compressed_size()).unwrap_or(usize::MAX);
        let limit = remaining.min(limits.max_file_bytes).min(compressed.saturating_mul(MAX_EXPANSION_RATIO));
        let mut buf = Vec::new();
        if let Err(err) = read_bounded(&mut entry, limit, &mut buf, budget) {
            *truncated_reason = Some(format!("ZIP extraction stopped at {entry_name}: {err}"));
            break;
        }
        budget.total_bytes = budget.total_bytes.saturating_add(buf.len());

        let full_path = format!("{container_path}!/{entry_name}");
        inspect_inner_entry(
            &full_path,
            &buf,
            depth,
            limits,
            yara,
            budget,
            findings,
            truncated_reason,
            build_files,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_tar(
    container_path: &str,
    data: &[u8],
    depth: usize,
    limits: &ScanLimits,
    yara: Option<&YaraScanner>,
    budget: &mut ArchiveBudget,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
    build_files: &mut Vec<String>,
) {
    let mut archive = TarArchive::new(Cursor::new(data));
    let Ok(entries) = archive.entries() else {
        *truncated_reason = Some(format!("Malformed TAR archive: {container_path}"));
        return;
    };

    for item in entries {
        if !budget.visit(limits, truncated_reason) {
            break;
        }
        let Ok(mut entry) = item else {
            continue;
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }

        let entry_name = entry
            .path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "unknown".to_string());
        if has_traversal(&entry_name) {
            findings.push(Finding {
                id: "ARCHIVE_PATH_TRAVERSAL".to_string(),
                severity: Severity::High,
                category: "archive".to_string(),
                title: "Tar path traversal entry".to_string(),
                detail: format!("Archive entry uses unsafe path `{entry_name}`."),
                path: format!("{container_path}!/{entry_name}"),
            });
        }

        let remaining = limits.max_decompressed_bytes.saturating_sub(budget.total_bytes);
        let mut buf = Vec::new();
        if read_bounded(&mut entry, remaining.min(limits.max_file_bytes), &mut buf, budget).is_err() {
            *truncated_reason = Some(format!("TAR extraction budget exceeded at {entry_name}."));
            break;
        }
        budget.total_bytes = budget.total_bytes.saturating_add(buf.len());

        let full_path = format!("{container_path}!/{entry_name}");
        inspect_inner_entry(
            &full_path,
            &buf,
            depth,
            limits,
            yara,
            budget,
            findings,
            truncated_reason,
            build_files,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_deb(
    container_path: &str,
    data: &[u8],
    depth: usize,
    limits: &ScanLimits,
    yara: Option<&YaraScanner>,
    budget: &mut ArchiveBudget,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
    build_files: &mut Vec<String>,
) {
    let mut archive = ar::Archive::new(Cursor::new(data));
    while let Some(Ok(mut entry)) = archive.next_entry() {
        if !budget.visit(limits, truncated_reason) {
            break;
        }
        let entry_name = String::from_utf8_lossy(entry.header().identifier()).into_owned();
        let remaining = limits.max_decompressed_bytes.saturating_sub(budget.total_bytes);
        let mut buf = Vec::new();
        if read_bounded(&mut entry, remaining.min(limits.max_file_bytes), &mut buf, budget).is_err() {
            *truncated_reason = Some(format!("DEB member exceeded size budget at {entry_name}."));
            break;
        }
        budget.total_bytes = budget.total_bytes.saturating_add(buf.len());
        let full_path = format!("{container_path}!/{entry_name}");
        if entry_name.starts_with("control.tar") || entry_name.starts_with("data.tar") {
            inspect_container(
                &full_path,
                &buf,
                ContentKind::Archive,
                depth + 1,
                limits,
                yara,
                budget,
                findings,
                truncated_reason,
                build_files,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_inner_entry(
    full_path: &str,
    buf: &[u8],
    depth: usize,
    limits: &ScanLimits,
    yara: Option<&YaraScanner>,
    budget: &mut ArchiveBudget,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
    build_files: &mut Vec<String>,
) {
    let inner_kind = magic::detect_content_kind(full_path, buf);
    crate::check_disguised_extension(full_path, findings);
    crate::check_spoofed_document_payload(full_path, inner_kind, findings);
    crate::check_trojan_bidi(full_path, buf, findings);
    crate::check_eicar_spec(full_path, buf, findings);

    if let Some(yara) = yara
        && !repo::is_non_executable_doc(full_path)
        && !repo::is_test_source_path(full_path)
        && let Err(err) = yara.scan_slice(full_path, buf, findings)
    {
        *truncated_reason = Some(format!("Rule scan error on {full_path}: {err}"));
    }

    match inner_kind {
        ContentKind::Archive | ContentKind::MacOsAppBundle | ContentKind::LinuxDeb => {
            inspect_container(
                full_path,
                buf,
                inner_kind,
                depth + 1,
                limits,
                yara,
                budget,
                findings,
                truncated_reason,
                build_files,
            );
        }
        ContentKind::WindowsPe
        | ContentKind::LinuxElf
        | ContentKind::LinuxAppImage
        | ContentKind::MacOsMachO => {
            let entropy = parsers::shannon_entropy(buf);
            let _ = parsers::inspect_native_binary(full_path, buf, inner_kind, entropy, findings);
        }
        ContentKind::AndroidApk
        | ContentKind::AndroidAab
        | ContentKind::AndroidApks
        | ContentKind::AndroidXapk => {
            let _ = parsers::inspect_android_package(
                full_path,
                buf,
                &[],
                limits,
                findings,
                truncated_reason,
            );
        }
        ContentKind::Shortcut => {
            shortcut::inspect_shortcut(full_path, buf, findings);
        }
        ContentKind::Script | ContentKind::MacroDocument | ContentKind::BrowserExtension => {
            if !repo::is_test_source_path(full_path) {
                repo::inspect_script_or_manifest(full_path, buf, inner_kind, findings);
            } else {
                repo::inspect_text_secrets_if_utf8(full_path, buf, findings);
            }
        }
        ContentKind::PlainText => {
            repo::inspect_text_secrets_if_utf8(full_path, buf, findings);
        }
        _ => {}
    }
}

fn read_bounded<R: Read>(reader: &mut R, limit: usize, out: &mut Vec<u8>, budget: &ArchiveBudget) -> Result<(), String> {
    let mut limited = reader.take(limit.saturating_add(1) as u64);
    let mut chunk = [0; 16 * 1024];
    loop {
        if budget.expired() {
            return Err("archive time limit reached".to_string());
        }
        let count = limited.read(&mut chunk).map_err(|err| err.to_string())?;
        if count == 0 {
            return Ok(());
        }
        if count > limit.saturating_sub(out.len()) {
            return Err("decompression cap exceeded".to_string());
        }
        out.extend_from_slice(&chunk[..count]);
    }
}

fn has_traversal(name: &str) -> bool {
    name.starts_with('/')
        || name.starts_with('\\')
        || name.split(['/', '\\']).any(|seg| seg == "..")
}
