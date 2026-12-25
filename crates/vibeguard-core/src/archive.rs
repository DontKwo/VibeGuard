use std::io::{Cursor, Read};

use flate2::read::GzDecoder;
use tar::Archive as TarArchive;
use zip::ZipArchive;

use crate::magic;
use crate::parsers;
use crate::repo;
use crate::shortcut;
use crate::types::{ContentKind, Finding, ScanLimits, Severity};
use crate::yara_engine::YaraScanner;

/// Recursively inspects ZIP, TAR/GZIP, DEB (`ar`), and DMG/PKG containers within strict bounds.
#[allow(clippy::too_many_arguments)]
pub fn inspect_container(
    container_path: &str,
    data: &[u8],
    kind: ContentKind,
    depth: usize,
    limits: &ScanLimits,
    yara: &YaraScanner,
    visited: &mut usize,
    total_bytes: &mut usize,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
    build_files: &mut Vec<String>,
) {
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
                    visited,
                    total_bytes,
                    findings,
                    truncated_reason,
                    build_files,
                );
            } else if data.starts_with(&[0x1f, 0x8b]) {
                let mut decoder = GzDecoder::new(Cursor::new(data));
                let mut decompressed = Vec::new();
                if read_bounded(
                    &mut decoder,
                    limits.max_decompressed_bytes.saturating_sub(*total_bytes),
                    &mut decompressed,
                )
                .is_err()
                {
                    *truncated_reason = Some("Gzip stream exceeded decompression budget.".to_string());
                    return;
                }
                *total_bytes = total_bytes.saturating_add(decompressed.len());
                inspect_tar(
                    container_path,
                    &decompressed,
                    depth + 1,
                    limits,
                    yara,
                    visited,
                    total_bytes,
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
                    visited,
                    total_bytes,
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
                visited,
                total_bytes,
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
    yara: &YaraScanner,
    visited: &mut usize,
    total_bytes: &mut usize,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
    build_files: &mut Vec<String>,
) {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(data)) else {
        *truncated_reason = Some(format!("Malformed ZIP archive: {container_path}"));
        return;
    };

    for idx in 0..archive.len() {
        if *visited >= limits.max_archive_entries {
            *truncated_reason = Some(format!("Archive entry limit ({}) reached.", limits.max_archive_entries));
            break;
        }
        *visited += 1;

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

        let remaining = limits.max_decompressed_bytes.saturating_sub(*total_bytes);
        let mut buf = Vec::new();
        if read_bounded(&mut entry, remaining.min(limits.max_file_bytes), &mut buf).is_err() {
            *truncated_reason = Some(format!("Decompression budget exceeded at {entry_name}."));
            break;
        }
        *total_bytes = total_bytes.saturating_add(buf.len());

        let full_path = format!("{container_path}!/{entry_name}");
        inspect_inner_entry(
            &full_path,
            &buf,
            depth,
            limits,
            yara,
            visited,
            total_bytes,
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
    yara: &YaraScanner,
    visited: &mut usize,
    total_bytes: &mut usize,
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
        if *visited >= limits.max_archive_entries {
            *truncated_reason = Some(format!("Archive entry limit ({}) reached.", limits.max_archive_entries));
            break;
        }
        let Ok(mut entry) = item else {
            continue;
        };
        if !entry.header().entry_type().is_file() {
            continue;
        }
        *visited += 1;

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

        let remaining = limits.max_decompressed_bytes.saturating_sub(*total_bytes);
        let mut buf = Vec::new();
        if read_bounded(&mut entry, remaining.min(limits.max_file_bytes), &mut buf).is_err() {
            *truncated_reason = Some(format!("TAR extraction budget exceeded at {entry_name}."));
            break;
        }
        *total_bytes = total_bytes.saturating_add(buf.len());

        let full_path = format!("{container_path}!/{entry_name}");
        inspect_inner_entry(
            &full_path,
            &buf,
            depth,
            limits,
            yara,
            visited,
            total_bytes,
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
    yara: &YaraScanner,
    visited: &mut usize,
    total_bytes: &mut usize,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
    build_files: &mut Vec<String>,
) {
    let mut archive = ar::Archive::new(Cursor::new(data));
    while let Some(Ok(mut entry)) = archive.next_entry() {
        let entry_name = String::from_utf8_lossy(entry.header().identifier()).into_owned();
        let remaining = limits.max_decompressed_bytes.saturating_sub(*total_bytes);
        let mut buf = Vec::new();
        if read_bounded(&mut entry, remaining.min(limits.max_file_bytes), &mut buf).is_err() {
            *truncated_reason = Some(format!("DEB member exceeded size budget at {entry_name}."));
            break;
        }
        *total_bytes = total_bytes.saturating_add(buf.len());
        let full_path = format!("{container_path}!/{entry_name}");
        if entry_name.starts_with("control.tar") || entry_name.starts_with("data.tar") {
            inspect_container(
                &full_path,
                &buf,
                ContentKind::Archive,
                depth + 1,
                limits,
                yara,
                visited,
                total_bytes,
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
    yara: &YaraScanner,
    visited: &mut usize,
    total_bytes: &mut usize,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
    build_files: &mut Vec<String>,
) {
    let inner_kind = magic::detect_content_kind(full_path, buf);
    crate::check_disguised_extension(full_path, findings);
    crate::check_spoofed_document_payload(full_path, inner_kind, findings);
    crate::check_trojan_bidi(full_path, buf, findings);
    crate::check_eicar_spec(full_path, buf, findings);

    if !repo::is_non_executable_doc(full_path) && !repo::is_test_source_path(full_path) {
        let _ = yara.scan_slice(full_path, buf, findings);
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
                visited,
                total_bytes,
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

fn read_bounded<R: Read>(reader: &mut R, limit: usize, out: &mut Vec<u8>) -> Result<(), String> {
    let mut limited = reader.take((limit + 1) as u64);
    limited.read_to_end(out).map_err(|e| e.to_string())?;
    if out.len() > limit {
        return Err("decompression cap exceeded".to_string());
    }
    Ok(())
}

fn has_traversal(name: &str) -> bool {
    name.starts_with('/')
        || name.starts_with('\\')
        || name.split(['/', '\\']).any(|seg| seg == "..")
}
