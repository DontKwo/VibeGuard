use std::collections::BTreeSet;
use std::io::{Cursor, Read};

use goblin::Object;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::types::{
    AndroidPackageReport, BinaryInspection, ContentKind, Finding, ScanLimits, Severity,
};

const SUSPICIOUS_WIN_IMPORTS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "QueueUserAPC",
    "SetWindowsHookEx",
];

const PACKER_SECTION_MARKERS: &[&str] = &["UPX", "ASPACK", "MPRESS", "ENIGMA", "PETITE"];

const SUSPICIOUS_UNIX_IMPORTS: &[&str] = &["ptrace", "dlopen", "mprotect", "execve"];

const HIGH_RISK_ANDROID_PERMS: &[&str] = &[
    "BIND_ACCESSIBILITY_SERVICE",
    "SYSTEM_ALERT_WINDOW",
    "READ_SMS",
    "RECEIVE_SMS",
    "SEND_SMS",
    "BIND_DEVICE_ADMIN",
    "REQUEST_INSTALL_PACKAGES",
    "MANAGE_EXTERNAL_STORAGE",
];

const KNOWN_TRACKER_PATTERNS: &[(&str, &str)] = &[
    ("com/facebook/ads", "Meta Audience Network"),
    ("com/appsflyer", "AppsFlyer"),
    ("com/adjust/sdk", "Adjust"),
    ("com/google/firebase/analytics", "Firebase Analytics"),
    ("com/unity3d/ads", "Unity Ads"),
    ("com/applovin", "AppLovin"),
];

const DCL_INDICATORS: &[&str] = &[
    "DexClassLoader",
    "PathClassLoader",
    "InMemoryDexClassLoader",
    "dalvik/system/DexFile",
];

/// Computes Shannon entropy in bits per byte [0.0, 8.0].
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count == 0 {
            continue;
        }
        let prob = (count as f64) / total;
        entropy -= prob * prob.log2();
    }
    entropy
}

/// Inspects PE, ELF, and Mach-O native binaries statically via goblin.
pub fn inspect_native_binary(
    path: &str,
    data: &[u8],
    kind: ContentKind,
    entropy: f64,
    findings: &mut Vec<Finding>,
) -> BinaryInspection {
    let mut suspicious_imports: Vec<String> = Vec::new();
    let mut has_embedded_signature = false;
    let mut packed_hint: Option<String> = None;
    let mut executable_section_high_entropy = false;
    let mut parsed_sections_checked = false;
    let mut format = format!("{kind:?}");
    let mut architecture = "unknown".to_string();

    match Object::parse(data) {
        Ok(Object::PE(pe)) => {
            format = if pe.is_64 { "PE32+" } else { "PE32" }.to_string();
            architecture = format!("0x{:04x}", pe.header.coff_header.machine);
            has_embedded_signature = pe
                .header
                .optional_header
                .and_then(|opt| opt.data_directories.get_certificate_table().copied())
                .is_some_and(|dir| dir.size > 0);
            for import in &pe.imports {
                let name_str = import.name.as_ref();
                if SUSPICIOUS_WIN_IMPORTS.contains(&name_str) {
                    suspicious_imports.push(name_str.to_string());
                }
            }
            for section in &pe.sections {
                if let Ok(sec_name) = section.name() {
                    let upper = sec_name.to_ascii_uppercase();
                    if PACKER_SECTION_MARKERS.iter().any(|m| upper.contains(m)) {
                        packed_hint = Some(format!("Packed section {sec_name}"));
                    }
                }
                const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
                if section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
                    parsed_sections_checked = true;
                    let start = section.pointer_to_raw_data as usize;
                    let size = section.size_of_raw_data as usize;
                    if start < data.len() && size > 0 {
                        let end = start.saturating_add(size).min(data.len());
                        if shannon_entropy(&data[start..end]) > 7.55 {
                            executable_section_high_entropy = true;
                        }
                    }
                }
            }
        }
        Ok(Object::Elf(elf)) => {
            format = if elf.is_64 { "ELF64" } else { "ELF32" }.to_string();
            architecture = format!("e_machine={}", elf.header.e_machine);
            for dyn_sym in &elf.dynsyms {
                if let Some(sym_name) = elf.dynstrtab.get_at(dyn_sym.st_name)
                    && SUSPICIOUS_UNIX_IMPORTS.contains(&sym_name)
                {
                    suspicious_imports.push(sym_name.to_string());
                }
            }
            for sh in &elf.section_headers {
                const SHF_EXECINSTR: u64 = 0x4;
                if sh.sh_flags & SHF_EXECINSTR != 0 {
                    parsed_sections_checked = true;
                    let start = sh.sh_offset as usize;
                    let size = sh.sh_size as usize;
                    if start < data.len() && size > 0 {
                        let end = start.saturating_add(size).min(data.len());
                        if shannon_entropy(&data[start..end]) > 7.55 {
                            executable_section_high_entropy = true;
                        }
                    }
                }
            }
        }
        Ok(Object::Mach(goblin::mach::Mach::Binary(macho))) => {
            format = if macho.is_64 { "Mach-O 64" } else { "Mach-O 32" }.to_string();
            architecture = format!("cputype={}", macho.header.cputype);
            has_embedded_signature = macho.load_commands.iter().any(|lc| {
                matches!(lc.command, goblin::mach::load_command::CommandVariant::CodeSignature(_))
            });
            if let Ok(imports) = macho.imports() {
                for imp in imports {
                    if SUSPICIOUS_UNIX_IMPORTS.iter().any(|item| imp.name.contains(item)) {
                        suspicious_imports.push(imp.name.to_string());
                    }
                }
            }
        }
        Ok(Object::Mach(goblin::mach::Mach::Fat(_))) => {
            format = "Mach-O Universal".to_string();
            architecture = "multi-arch".to_string();
        }
        Ok(_) => {}
        Err(err) => {
            findings.push(Finding {
                id: "BIN_PARSE_ERROR".to_string(),
                severity: Severity::Medium,
                category: "binary".to_string(),
                title: "Malformed executable headers".to_string(),
                detail: format!("Binary parser reported structural error: {err}"),
                path: path.to_string(),
            });
        }
    }

    if packed_hint.is_some() || executable_section_high_entropy || (!parsed_sections_checked && entropy > 7.6) {
        packed_hint.get_or_insert_with(|| format!("High executable entropy ({entropy:.2}/8.0)"));
        findings.push(Finding {
            id: "BIN_HIGH_ENTROPY".to_string(),
            severity: Severity::Medium,
            category: "packing".to_string(),
            title: "Executable code section suggests packing or encryption".to_string(),
            detail: format!("Whole-file entropy is {entropy:.2}/8.0 with packed/high-entropy executable code."),
            path: path.to_string(),
        });
    } else if entropy > 7.35 {
        findings.push(Finding {
            id: "BIN_COMPRESSED_ASSETS".to_string(),
            severity: Severity::Info,
            category: "packing".to_string(),
            title: "Embedded compressed assets detected".to_string(),
            detail: format!(
                "Whole-file entropy is {entropy:.2}/8.0 while executable code sections appear normal (common in bundled desktop apps)."
            ),
            path: path.to_string(),
        });
    }

    if !suspicious_imports.is_empty() {
        findings.push(Finding {
            id: "BIN_SENSITIVE_APIS".to_string(),
            severity: Severity::Medium,
            category: "imports".to_string(),
            title: "Sensitive process or injection APIs imported".to_string(),
            detail: format!("Imported APIs: {}", suspicious_imports.join(", ")),
            path: path.to_string(),
        });
    }

    if matches!(kind, ContentKind::WindowsPe | ContentKind::MacOsMachO) && !has_embedded_signature {
        findings.push(Finding {
            id: "BIN_UNSIGNED".to_string(),
            severity: Severity::Low,
            category: "signature".to_string(),
            title: "No embedded code signature found".to_string(),
            detail: "Unsigned executable binary; verify download source before running.".to_string(),
            path: path.to_string(),
        });
    }

    BinaryInspection {
        format,
        architecture,
        has_embedded_signature,
        suspicious_imports,
        packed_hint,
    }
}

/// Inspects Android APK / AAB / APKS / XAPK packages without executing code.
pub fn inspect_android_package(
    path: &str,
    data: &[u8],
    previous_signers: &[String],
    limits: &ScanLimits,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
) -> AndroidPackageReport {
    let mut permissions: BTreeSet<String> = BTreeSet::new();
    let mut high_risk_permissions: BTreeSet<String> = BTreeSet::new();
    let mut exported_components: BTreeSet<String> = BTreeSet::new();
    let mut trackers: BTreeSet<String> = BTreeSet::new();
    let mut native_libraries: BTreeSet<String> = BTreeSet::new();
    let mut dynamic_code_loading: BTreeSet<String> = BTreeSet::new();
    let mut signer_sha256s: BTreeSet<String> = BTreeSet::new();
    let mut package_name: Option<String> = None;

    extract_apk_v2_v3_signers(data, &mut signer_sha256s);

    let cursor = Cursor::new(data);
    if let Ok(mut archive) = ZipArchive::new(cursor) {
        let mut total_read = 0usize;
        let entry_cap = archive.len().min(limits.max_archive_entries);
        if archive.len() > limits.max_archive_entries {
            *truncated_reason = Some(format!(
                "Package has {} entries, exceeding scan cap {}",
                archive.len(),
                limits.max_archive_entries
            ));
        }
        for idx in 0..entry_cap {
            let Ok(mut file) = archive.by_index(idx) else {
                continue;
            };
            let Ok(entry_cow) = file.name() else {
                continue;
            };
            let entry_name = entry_cow.into_owned();
            let lower = entry_name.to_ascii_lowercase();

            if lower.starts_with("lib/") && lower.ends_with(".so") {
                native_libraries.insert(entry_name.clone());
            }
            if lower.starts_with("meta-inf/") && (lower.ends_with(".rsa") || lower.ends_with(".dsa") || lower.ends_with(".ec")) {
                let mut sig_buf = Vec::new();
                if read_capped(&mut file, 512 * 1024, &mut sig_buf).is_ok() && signer_sha256s.is_empty() {
                    let digest = hex::encode(Sha256::digest(&sig_buf));
                    signer_sha256s.insert(format!("v1-cert-blob:{digest}"));
                }
            }
            if lower == "androidmanifest.xml" || lower == "base/manifest/androidmanifest.xml" {
                let mut buf = Vec::new();
                if read_capped(&mut file, 4 * 1024 * 1024, &mut buf).is_ok() {
                    total_read = total_read.saturating_add(buf.len());
                    parse_android_manifest_strings(
                        &buf,
                        &mut package_name,
                        &mut permissions,
                        &mut exported_components,
                    );
                }
            } else if lower.starts_with("classes") && lower.ends_with(".dex") {
                let mut buf = Vec::new();
                if total_read < limits.max_decompressed_bytes
                    && read_capped(&mut file, 16 * 1024 * 1024, &mut buf).is_ok()
                {
                    total_read = total_read.saturating_add(buf.len());
                    scan_dex_indicators(&buf, &mut trackers, &mut dynamic_code_loading);
                }
            }
        }
    }

    for perm in &permissions {
        for risky in HIGH_RISK_ANDROID_PERMS {
            if perm.contains(risky) {
                high_risk_permissions.insert(perm.clone());
            }
        }
    }

    if !high_risk_permissions.is_empty() {
        let joined: Vec<String> = high_risk_permissions.iter().cloned().collect();
        findings.push(Finding {
            id: "APK_HIGH_RISK_PERMS".to_string(),
            severity: Severity::High,
            category: "android_permissions".to_string(),
            title: "Sensitive Android permissions requested".to_string(),
            detail: format!("Requests high-risk permissions: {}", joined.join(", ")),
            path: path.to_string(),
        });
    }

    if !dynamic_code_loading.is_empty() {
        let joined: Vec<String> = dynamic_code_loading.iter().cloned().collect();
        findings.push(Finding {
            id: "APK_DYNAMIC_CODE".to_string(),
            severity: Severity::High,
            category: "android_dcl".to_string(),
            title: "Dynamic code loading APIs detected".to_string(),
            detail: format!("DEX references dynamic loaders: {}", joined.join(", ")),
            path: path.to_string(),
        });
    }

    if !exported_components.is_empty() {
        findings.push(Finding {
            id: "APK_EXPORTED_COMPONENTS".to_string(),
            severity: Severity::Low,
            category: "android_surface".to_string(),
            title: "Exported components found".to_string(),
            detail: format!("{} exported component entries discovered.", exported_components.len()),
            path: path.to_string(),
        });
    }

    let signer_vec: Vec<String> = signer_sha256s.into_iter().collect();
    let signer_changed_from_baseline = !previous_signers.is_empty()
        && !signer_vec.is_empty()
        && !signer_vec.iter().any(|s| previous_signers.contains(s));

    if signer_changed_from_baseline {
        findings.push(Finding {
            id: "APK_SIGNER_CHANGED".to_string(),
            severity: Severity::Malicious,
            category: "android_signer".to_string(),
            title: "APK signing certificate changed from baseline".to_string(),
            detail: "Package signing key does not match the previously recorded signer.".to_string(),
            path: path.to_string(),
        });
    }

    AndroidPackageReport {
        package_name,
        permissions: permissions.into_iter().collect(),
        high_risk_permissions: high_risk_permissions.into_iter().collect(),
        exported_components: exported_components.into_iter().collect(),
        trackers_detected: trackers.into_iter().collect(),
        native_libraries: native_libraries.into_iter().collect(),
        dynamic_code_loading: dynamic_code_loading.into_iter().collect(),
        signer_sha256s: signer_vec,
        signer_changed_from_baseline,
    }
}

/// Inspects iOS IPA metadata statically (inspection only).
pub fn inspect_ios_ipa(
    path: &str,
    data: &[u8],
    limits: &ScanLimits,
    findings: &mut Vec<Finding>,
    truncated_reason: &mut Option<String>,
) {
    let cursor = Cursor::new(data);
    let Ok(mut archive) = ZipArchive::new(cursor) else {
        *truncated_reason = Some("Could not open IPA ZIP container.".to_string());
        return;
    };
    let mut found_plist = false;
    let cap = archive.len().min(limits.max_archive_entries);
    for idx in 0..cap {
        let Ok(mut file) = archive.by_index(idx) else {
            continue;
        };
        let Ok(entry_cow) = file.name() else {
            continue;
        };
        let entry_name = entry_cow.into_owned();
        if entry_name.ends_with(".app/Info.plist") {
            let mut buf = Vec::new();
            if read_capped(&mut file, 1024 * 1024, &mut buf).is_ok() {
                found_plist = true;
                if let Ok(val) = plist::Value::from_reader_xml(Cursor::new(&buf))
                    .or_else(|_| plist::Value::from_reader(Cursor::new(&buf)))
                    && let Some(dict) = val.as_dictionary()
                {
                    let bundle_id = dict
                        .get("CFBundleIdentifier")
                        .and_then(|v| v.as_string())
                        .unwrap_or("unknown");
                    findings.push(Finding {
                        id: "IPA_METADATA".to_string(),
                        severity: Severity::Info,
                        category: "ios_ipa".to_string(),
                        title: "iOS IPA inspected statically".to_string(),
                        detail: format!("Bundle ID: {bundle_id} (inspection only; iOS execution unsupported)."),
                        path: path.to_string(),
                    });
                }
            }
        }
    }
    if !found_plist {
        *truncated_reason = Some("IPA container missing Info.plist.".to_string());
    }
}

fn read_capped<R: Read>(reader: &mut R, max_bytes: usize, out: &mut Vec<u8>) -> Result<(), String> {
    let mut limited = reader.take((max_bytes + 1) as u64);
    limited.read_to_end(out).map_err(|e| e.to_string())?;
    if out.len() > max_bytes {
        out.truncate(max_bytes);
        return Err("entry size cap exceeded".to_string());
    }
    Ok(())
}

fn extract_apk_v2_v3_signers(data: &[u8], signers: &mut BTreeSet<String>) {
    const MAGIC: &[u8; 16] = b"APK Sig Block 42";
    let Some(pos) = data.windows(MAGIC.len()).rposition(|win| win == MAGIC) else {
        return;
    };
    if pos < 8 {
        return;
    }
    let size_bytes: [u8; 8] = match data[pos - 8..pos].try_into() {
        Ok(arr) => arr,
        Err(_) => return,
    };
    let block_size = u64::from_le_bytes(size_bytes) as usize;
    let block_start = pos.saturating_sub(block_size).saturating_add(16);
    if block_start < pos {
        let digest = hex::encode(Sha256::digest(&data[block_start..pos]));
        signers.insert(format!("apk-sig-block:{digest}"));
    }
}

fn parse_android_manifest_strings(
    buf: &[u8],
    package_name: &mut Option<String>,
    permissions: &mut BTreeSet<String>,
    exported_components: &mut BTreeSet<String>,
) {
    let strings = extract_printable_utf_strings(buf);
    for text in strings {
        if text.starts_with("android.permission.") {
            permissions.insert(text);
        } else if text == "exported" {
            exported_components.insert("manifest_exported_attr".to_string());
        } else if package_name.is_none()
            && text.contains('.')
            && !text.contains('/')
            && !text.contains(' ')
            && !text.starts_with("http")
            && !text.starts_with("android.")
            && text.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '_')
            && text.len() >= 5
        {
            *package_name = Some(text);
        }
    }
}

fn scan_dex_indicators(
    buf: &[u8],
    trackers: &mut BTreeSet<String>,
    dcl: &mut BTreeSet<String>,
) {
    for (needle, label) in KNOWN_TRACKER_PATTERNS {
        if buf.windows(needle.len()).any(|w| w == needle.as_bytes()) {
            trackers.insert((*label).to_string());
        }
    }
    for needle in DCL_INDICATORS {
        if buf.windows(needle.len()).any(|w| w == needle.as_bytes()) {
            dcl.insert((*needle).to_string());
        }
    }
}

fn extract_printable_utf_strings(buf: &[u8]) -> Vec<String> {
    let mut results = Vec::new();
    let mut ascii_run = Vec::new();
    for &byte in buf {
        if byte.is_ascii_graphic() {
            ascii_run.push(byte);
        } else {
            if ascii_run.len() >= 4
                && let Ok(text) = String::from_utf8(std::mem::take(&mut ascii_run))
            {
                results.push(text);
            }
            ascii_run.clear();
        }
    }
    if ascii_run.len() >= 4
        && let Ok(text) = String::from_utf8(ascii_run)
    {
        results.push(text);
    }

    // Also decode UTF-16LE runs common in AXML string pools.
    let mut utf16_run: Vec<u16> = Vec::new();
    for chunk in buf.chunks_exact(2) {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if (0x20..=0x7e).contains(&unit) {
            utf16_run.push(unit);
        } else {
            if utf16_run.len() >= 4
                && let Ok(text) = String::from_utf16(&utf16_run)
            {
                results.push(text);
            }
            utf16_run.clear();
        }
    }
    results
}
