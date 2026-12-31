use crate::types::{Finding, Severity};

const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// Parsed shortcut metadata extracted without shell execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShortcutMetadata {
    pub shortcut_kind: String,
    pub target_path: Option<String>,
    pub relative_path: Option<String>,
    pub working_dir: Option<String>,
    pub arguments: Option<String>,
    pub icon_location: Option<String>,
}

/// Returns true when bytes match a Windows Shell Link (`.lnk`) header.
pub fn is_windows_lnk(data: &[u8]) -> bool {
    data.len() >= 76 && data[..4] == [0x4c, 0x00, 0x00, 0x00] && data[4..20] == LNK_CLSID
}

/// Returns true when UTF-8 text matches an `.url` InternetShortcut or XDG `.desktop` entry.
pub fn is_text_shortcut(name: &str, data: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let head = text.trim_start_matches('\u{feff}').trim_start();
    (lower.ends_with(".url") || head.starts_with("[InternetShortcut]"))
        && head.contains("URL=")
        || ((lower.ends_with(".desktop") || head.contains("[Desktop Entry]"))
            && (head.contains("\nExec=") || head.starts_with("Exec=") || head.contains("\nURL=")))
}

/// Extracts target path, arguments, and working directory from `.lnk`, `.url`, or `.desktop` bytes.
pub fn parse_shortcut_metadata(name: &str, data: &[u8]) -> Option<ShortcutMetadata> {
    if is_windows_lnk(data) {
        return Some(parse_ms_shllink(data));
    }
    let text = std::str::from_utf8(data).ok()?;
    let trimmed = text.trim_start_matches('\u{feff}');
    if name.to_ascii_lowercase().ends_with(".url") || trimmed.contains("[InternetShortcut]") {
        let mut meta = ShortcutMetadata {
            shortcut_kind: "windows_url".to_string(),
            ..Default::default()
        };
        for line in trimmed.lines() {
            let line = line.trim();
            if let Some(val) = line.strip_prefix("URL=") {
                meta.target_path = Some(val.trim().to_string());
            } else if let Some(val) = line.strip_prefix("IconFile=") {
                meta.icon_location = Some(val.trim().to_string());
            } else if let Some(val) = line.strip_prefix("WorkingDirectory=") {
                meta.working_dir = Some(val.trim().to_string());
            }
        }
        return Some(meta);
    }

    if name.to_ascii_lowercase().ends_with(".desktop") || trimmed.contains("[Desktop Entry]") {
        let mut meta = ShortcutMetadata {
            shortcut_kind: "xdg_desktop".to_string(),
            ..Default::default()
        };
        for line in trimmed.lines() {
            let line = line.trim();
            if let Some(val) = line.strip_prefix("Exec=")
                && meta.target_path.is_none()
            {
                let mut parts = split_desktop_exec(val.trim());
                if !parts.is_empty() {
                    let exe = parts.remove(0);
                    meta.target_path = Some(exe);
                    if !parts.is_empty() {
                        meta.arguments = Some(parts.join(" "));
                    }
                }
            } else if let Some(val) = line.strip_prefix("URL=")
                && meta.target_path.is_none()
            {
                meta.target_path = Some(val.trim().to_string());
            } else if let Some(val) = line.strip_prefix("Path=") {
                meta.working_dir = Some(val.trim().to_string());
            } else if let Some(val) = line.strip_prefix("Icon=") {
                meta.icon_location = Some(val.trim().to_string());
            }
        }
        return Some(meta);
    }

    None
}

fn split_desktop_exec(exec_val: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut curr = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';
    for ch in exec_val.chars() {
        if in_quotes {
            if ch == quote_char {
                in_quotes = false;
            } else {
                curr.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
        } else if ch.is_whitespace() {
            if !curr.is_empty() {
                if !curr.starts_with('%') {
                    tokens.push(curr.clone());
                }
                curr.clear();
            }
        } else {
            curr.push(ch);
        }
    }
    if !curr.is_empty() && !curr.starts_with('%') {
        tokens.push(curr);
    }
    tokens
}

fn le_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn parse_ms_shllink(data: &[u8]) -> ShortcutMetadata {
    let mut meta = ShortcutMetadata {
        shortcut_kind: "windows_lnk".to_string(),
        ..Default::default()
    };
    let flags = le_u32(data, 20);
    let is_unicode = (flags & 0x0000_0080) != 0;
    let mut cursor = 76usize;

    if (flags & 0x0000_0001) != 0 {
        if cursor + 2 > data.len() {
            return meta;
        }
        let id_list_size = u16::from_le_bytes([data[cursor], data[cursor + 1]]) as usize;
        cursor = cursor.saturating_add(2).saturating_add(id_list_size);
        if cursor > data.len() {
            return meta;
        }
    }

    if (flags & 0x0000_0002) != 0 {
        if cursor + 12 > data.len() {
            return meta;
        }
        let link_info_size = le_u32(data, cursor) as usize;
        let header_size = le_u32(data, cursor + 4) as usize;
        let info_flags = le_u32(data, cursor + 8);
        let block_end = cursor.saturating_add(link_info_size).min(data.len());
        if (info_flags & 0x01) != 0 && block_end > cursor + 28 {
            let local_base_off = le_u32(data, cursor + 16) as usize;
            let suffix_off = le_u32(data, cursor + 24) as usize;
            let (base, suffix) = if header_size >= 0x24 && cursor + 36 <= block_end {
                let uni_base_off = le_u32(data, cursor + 28) as usize;
                let uni_suffix_off = le_u32(data, cursor + 32) as usize;
                (
                    read_utf16_z(data, cursor + uni_base_off, block_end)
                        .or_else(|| read_ascii_z(data, cursor + local_base_off, block_end)),
                    read_utf16_z(data, cursor + uni_suffix_off, block_end)
                        .or_else(|| read_ascii_z(data, cursor + suffix_off, block_end)),
                )
            } else {
                (
                    read_ascii_z(data, cursor + local_base_off, block_end),
                    read_ascii_z(data, cursor + suffix_off, block_end),
                )
            };
            if let Some(base_str) = base {
                let combined = match suffix {
                    Some(suf) if !suf.is_empty() && !base_str.ends_with(&suf) => {
                        format!("{base_str}{suf}")
                    }
                    _ => base_str,
                };
                if !combined.trim().is_empty() {
                    meta.target_path = Some(combined);
                }
            }
        }
        cursor = block_end;
    }

    let mut read_string_data = |flag_bit: u32| -> Option<String> {
        if (flags & flag_bit) == 0 || cursor + 2 > data.len() {
            return None;
        }
        let char_count = u16::from_le_bytes([data[cursor], data[cursor + 1]]) as usize;
        cursor += 2;
        if is_unicode {
            let byte_len = char_count.saturating_mul(2);
            if cursor + byte_len > data.len() {
                cursor = data.len();
                return None;
            }
            let decoded_text = decode_utf16le(&data[cursor..cursor + byte_len]);
            cursor += byte_len;
            Some(decoded_text)
        } else {
            if cursor + char_count > data.len() {
                cursor = data.len();
                return None;
            }
            let decoded_text = String::from_utf8_lossy(&data[cursor..cursor + char_count]).into_owned();
            cursor += char_count;
            Some(decoded_text)
        }
    };

    let _display_label = read_string_data(0x0000_0004);
    meta.relative_path = read_string_data(0x0000_0008);
    meta.working_dir = read_string_data(0x0000_0010);
    meta.arguments = read_string_data(0x0000_0020);
    meta.icon_location = read_string_data(0x0000_0040);

    // Inspect ExtraData blocks for EnvironmentVariableDataBlock (0xA000_0001) when LinkInfo omitted target.
    while cursor + 8 <= data.len() {
        let block_size = le_u32(data, cursor) as usize;
        if block_size < 4 || cursor + block_size > data.len() {
            break;
        }
        let block_sig = le_u32(data, cursor + 4);
        if block_sig == 0xA000_0001 && block_size >= 788 {
            let env_target = read_utf16_z(data, cursor + 268, cursor + block_size).or_else(|| read_ascii_z(data, cursor + 8, cursor + 268));
            if meta.target_path.is_none()
                && let Some(resolved_env) = env_target
                && !resolved_env.trim().is_empty()
            {
                meta.target_path = Some(resolved_env);
            }
        }
        cursor += block_size;
    }

    meta
}

fn read_ascii_z(data: &[u8], start: usize, end: usize) -> Option<String> {
    if start >= end || start >= data.len() {
        return None;
    }
    let slice = &data[start..end.min(data.len())];
    let len = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if len == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&slice[..len]).into_owned())
}

fn read_utf16_z(data: &[u8], start: usize, end: usize) -> Option<String> {
    if start >= end || start + 2 > data.len() {
        return None;
    }
    let slice = &data[start..end.min(data.len())];
    let mut u16s = Vec::new();
    for chunk in slice.chunks_exact(2) {
        let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
        if ch == 0 {
            break;
        }
        u16s.push(ch);
    }
    if u16s.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&u16s))
}

fn decode_utf16le(slice: &[u8]) -> String {
    let u16s: Vec<u16> = slice
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    String::from_utf16_lossy(&u16s)
        .trim_end_matches('\0')
        .to_string()
}

/// Audits parsed shortcut metadata for hidden launcher commands, encoded scripts, or remote URLs.
pub fn inspect_shortcut(name: &str, data: &[u8], findings: &mut Vec<Finding>) {
    let Some(meta) = parse_shortcut_metadata(name, data) else {
        return;
    };

    let target = meta.target_path.clone().unwrap_or_default();
    let args = meta.arguments.clone().unwrap_or_default();
    let combined = format!("{target} {args}").to_ascii_lowercase();

    if !target.is_empty() {
        let detail = if args.is_empty() {
            format!("Shortcut target: {target}")
        } else {
            format!("Shortcut target: {target} (args: {args})")
        };
        findings.push(Finding {
            id: "SHORTCUT_TARGET_RESOLVED".to_string(),
            severity: Severity::Info,
            category: "shortcut".to_string(),
            title: "Shortcut target metadata inspected".to_string(),
            detail,
            path: name.to_string(),
        });
    }

    let lolbins = ["powershell", "pwsh", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil"];
    let hits_lolbin = lolbins.iter().any(|bin| combined.contains(bin));
    let has_hidden_exec = combined.contains("-enc")
        || combined.contains("-encodedcommand")
        || combined.contains("-w hidden")
        || combined.contains("-windowstyle hidden")
        || combined.contains("downloadstring")
        || combined.contains("frombase64string");

    if hits_lolbin && has_hidden_exec {
        findings.push(Finding {
            id: "SHORTCUT_OBFUSCATED_CMD".to_string(),
            severity: Severity::High,
            category: "shortcut".to_string(),
            title: "Shortcut invokes obfuscated or hidden script command".to_string(),
            detail: format!("Target/arguments launch a script interpreter with hidden or encoded options: {target} {args}"),
            path: name.to_string(),
        });
    } else if target.starts_with("//")
        || target.starts_with("\\\\")
        || combined.replace('\\', "/").contains(&["/app", "data/local/temp/"].concat())
        || combined.replace('\\', "/").contains("%temp%/")
    {
        findings.push(Finding {
            id: "SHORTCUT_SUSPICIOUS_LOCATION".to_string(),
            severity: Severity::Medium,
            category: "shortcut".to_string(),
            title: "Shortcut points to temporary or remote network location".to_string(),
            detail: format!("Target resolves to {target}"),
            path: name.to_string(),
        });
    } else if target.to_ascii_lowercase().starts_with("http://") {
        findings.push(Finding {
            id: "SHORTCUT_INSECURE_HTTP".to_string(),
            severity: Severity::Low,
            category: "shortcut".to_string(),
            title: "Shortcut opens unencrypted HTTP URL".to_string(),
            detail: format!("Target opens {target}"),
            path: name.to_string(),
        });
    }
}
