use std::io::Cursor;

use zip::ZipArchive;

use crate::shortcut::{is_text_shortcut, is_windows_lnk};
use crate::types::ContentKind;

/// Detects file or package format from content bytes before trusting filenames.
pub fn detect_content_kind(name: &str, data: &[u8]) -> ContentKind {
    if is_windows_lnk(data) || is_text_shortcut(name, data) {
        return ContentKind::Shortcut;
    }
    if data.starts_with(b"MZ") && data.len() > 64 {
        return ContentKind::WindowsPe;
    }
    if data.starts_with(b"\x7fELF") {
        if data.len() >= 12 && &data[8..10] == b"AI" {
            return ContentKind::LinuxAppImage;
        }
        return ContentKind::LinuxElf;
    }
    if is_macho_magic(data) {
        return ContentKind::MacOsMachO;
    }
    if data.starts_with(b"!<arch>\n") {
        return ContentKind::LinuxDeb;
    }
    if data.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        return ContentKind::LinuxRpm;
    }
    if data.starts_with(b"xar!") {
        return ContentKind::MacOsPkg;
    }
    if data.starts_with(b"Cr24") {
        return ContentKind::BrowserExtension;
    }
    if data.starts_with(b"hsqs") {
        return ContentKind::LinuxSnap;
    }
    if data.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        return classify_ole2(name, data);
    }
    if data.len() >= 512 && &data[data.len() - 512..data.len() - 508] == b"koly" {
        return ContentKind::MacOsDmg;
    }
    if data.len() > 0x8006 && &data[0x8001..0x8006] == b"CD001" {
        return ContentKind::DiskImage;
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return classify_zip_container(name, data);
    }
    if data.starts_with(&[0x1f, 0x8b]) || looks_like_ustar(data) {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".flatpak") {
            return ContentKind::LinuxFlatpak;
        }
        return ContentKind::Archive;
    }
    if looks_like_script(name, data) {
        return ContentKind::Script;
    }
    if looks_like_browser_manifest(data) {
        return ContentKind::BrowserExtension;
    }
    if std::str::from_utf8(data).is_ok() {
        return ContentKind::PlainText;
    }
    ContentKind::UnknownBinary
}

fn is_macho_magic(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    matches!(
        &data[..4],
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
    )
}

fn looks_like_ustar(data: &[u8]) -> bool {
    data.len() >= 265 && &data[257..262] == b"ustar"
}

fn classify_ole2(name: &str, data: &[u8]) -> ContentKind {
    if data.windows(8).any(|win| win == b"M\0S\0I\0" || win == b"SummaryI")
        && name.to_ascii_lowercase().ends_with(".msi")
    {
        return ContentKind::WindowsMsi;
    }
    if data.windows(10).any(|win| win == b"VBA\0\0\0\0\0\0\0" || win == b"_VBA_PROJE") {
        return ContentKind::MacroDocument;
    }
    if name.to_ascii_lowercase().ends_with(".msi") {
        return ContentKind::WindowsMsi;
    }
    ContentKind::MacroDocument
}

fn classify_zip_container(name: &str, data: &[u8]) -> ContentKind {
    let cursor = Cursor::new(data);
    let Ok(mut archive) = ZipArchive::new(cursor) else {
        return ContentKind::Archive;
    };

    let mut has_android_manifest = false;
    let mut has_aab_manifest = false;
    let mut has_nested_apk = false;
    let mut has_ipa_payload = false;
    let mut has_vba_bin = false;
    let mut has_webext_manifest = false;
    let mut has_macos_app_plist = false;

    let limit = archive.len().min(512);
    for idx in 0..limit {
        let Ok(file) = archive.by_index_raw(idx) else {
            continue;
        };
        let Ok(entry_cow) = file.name() else {
            continue;
        };
        let entry = entry_cow.to_ascii_lowercase();
        if entry == "androidmanifest.xml" {
            has_android_manifest = true;
        } else if entry == "base/manifest/androidmanifest.xml" {
            has_aab_manifest = true;
        } else if entry.ends_with(".apk") {
            has_nested_apk = true;
        } else if entry.starts_with("payload/") && entry.contains(".app/info.plist") {
            has_ipa_payload = true;
        } else if entry.ends_with("vbaproject.bin") {
            has_vba_bin = true;
        } else if entry == "manifest.json" {
            has_webext_manifest = true;
        } else if entry.ends_with(".app/contents/info.plist") {
            has_macos_app_plist = true;
        }
    }

    if has_android_manifest {
        return ContentKind::AndroidApk;
    }
    if has_aab_manifest {
        return ContentKind::AndroidAab;
    }
    if has_nested_apk {
        if name.to_ascii_lowercase().ends_with(".xapk") {
            return ContentKind::AndroidXapk;
        }
        return ContentKind::AndroidApks;
    }
    if has_ipa_payload {
        return ContentKind::IosIpa;
    }
    if has_vba_bin {
        return ContentKind::MacroDocument;
    }
    if has_webext_manifest {
        return ContentKind::BrowserExtension;
    }
    if has_macos_app_plist {
        return ContentKind::MacOsAppBundle;
    }
    ContentKind::Archive
}

fn looks_like_script(name: &str, data: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    let has_script_ext = [
        ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".vbs",
        ".hta",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext));
    if has_script_ext && std::str::from_utf8(data).is_ok() {
        return true;
    }
    if data.starts_with(b"#!") {
        return true;
    }
    false
}

fn looks_like_browser_manifest(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    text.contains("\"manifest_version\"") && text.contains("\"permissions\"")
}
