use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use ureq::Agent;
use vibeguard_core::recompute_report_verdict;
use vibeguard_core::Scanner;
use vibeguard_core::shortcut::parse_shortcut_metadata;
use vibeguard_core::types::{Finding, ScanReport, ScanToolConfig, Severity, ToolCheckResult, Verdict, VirtualEntry};

use crate::external_tools::{RepoPackageQuery, run_external_file_checks, run_external_repo_checks};
use crate::read_download_origin;

/// Result of resolving shortcuts (`.lnk`, `.desktop`, `.url`, `.app`) and filesystem symlinks.
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedTarget {
    pub original_path: PathBuf,
    pub resolved_path: PathBuf,
    pub is_directory: bool,
    pub resolution_steps: Vec<String>,
    pub was_redirected: bool,
    pub shortcut_target_raw: Option<String>,
    pub shortcut_args: Option<String>,
    pub shortcut_bytes: Vec<(String, Vec<u8>)>,
}

/// Expands Windows `%VAR%` and Unix `$VAR` environment references in shortcut targets.
pub fn expand_path_env(raw: &str) -> String {
    let mut out = raw.trim().trim_matches('"').to_string();
    let mut start_search = 0usize;
    while let Some(open_rel) = out[start_search..].find('%') {
        let open_idx = start_search + open_rel;
        if let Some(close_rel) = out[open_idx + 1..].find('%') {
            let close_idx = open_idx + 1 + close_rel;
            let key = &out[open_idx + 1..close_idx];
            if !key.is_empty()
                && let Some(val) = std::env::var_os(key)
            {
                let val_str = val.to_string_lossy();
                out.replace_range(open_idx..=close_idx, &val_str);
                start_search = open_idx + val_str.len();
                continue;
            }
            start_search = close_idx + 1;
        } else {
            break;
        }
    }
    out
}

/// Resolves symlinks, junctions, `.lnk` shortcuts, `.desktop` files, and macOS `.app` bundles.
pub fn resolve_scan_target(raw_path: &Path) -> Result<ResolvedTarget, String> {
    let trimmed_str = raw_path.to_string_lossy();
    let cleaned = trimmed_str.trim().trim_matches('"');
    if cleaned.is_empty() {
        return Err("Enter a file or folder path first.".to_string());
    }

    let original = PathBuf::from(cleaned);
    let mut current = original.clone();
    let mut steps = Vec::new();
    let mut shortcut_bytes = Vec::new();
    let mut shortcut_target_raw = None;
    let mut shortcut_args = None;
    let mut visited = HashSet::new();

    for _hop in 0..16 {
        let meta = std::fs::symlink_metadata(&current)
            .map_err(|err| format!("Cannot inspect '{}': {err}", current.display()))?;

        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&current)
                .map_err(|err| format!("Failed reading symlink '{}': {err}", current.display()))?;
            let next = if target.is_absolute() {
                target
            } else {
                current
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(target)
            };
            steps.push(format!("Symlink {} -> {}", current.display(), next.display()));
            let canonical_key = next.to_string_lossy().to_ascii_lowercase();
            if !visited.insert(canonical_key) {
                return Err(format!("Symlink loop detected at '{}'.", current.display()));
            }
            current = next;
            continue;
        }

        if meta.is_dir() {
            if let Some(app_bin) = resolve_macos_app_bundle(&current) {
                steps.push(format!("macOS bundle {} -> {}", current.display(), app_bin.display()));
                let key = app_bin.to_string_lossy().to_ascii_lowercase();
                if visited.insert(key) {
                    current = app_bin;
                    continue;
                }
            }
            let canonical = std::fs::canonicalize(&current).unwrap_or_else(|_| current.clone());
            if canonical != current {
                steps.push(format!("Canonical dir {} -> {}", current.display(), canonical.display()));
                current = canonical;
            }
            return Ok(ResolvedTarget {
                was_redirected: !steps.is_empty(),
                original_path: original,
                resolved_path: current,
                is_directory: true,
                resolution_steps: steps,
                shortcut_target_raw,
                shortcut_args,
                shortcut_bytes,
            });
        }

        if let Some(ext) = current.extension().and_then(|e| e.to_str()) {
            let lower_ext = ext.to_ascii_lowercase();
            if matches!(lower_ext.as_str(), "lnk" | "desktop" | "url")
                && let Ok(raw_bytes) = std::fs::read(&current)
            {
                let name = current
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "shortcut".to_string());
                if let Some(parsed) = parse_shortcut_metadata(&name, &raw_bytes) {
                    #[cfg(target_os = "windows")]
                    let target_opt = parsed.target_path.clone().or_else(|| {
                        if lower_ext == "lnk" {
                            resolve_lnk_via_wsh(&current)
                        } else {
                            None
                        }
                    });
                    #[cfg(not(target_os = "windows"))]
                    let target_opt = parsed.target_path.clone();
                    if let Some(raw_target) = target_opt {
                        shortcut_target_raw = Some(raw_target.clone());
                        shortcut_args = parsed.arguments.clone();
                        shortcut_bytes.push((name.clone(), raw_bytes));

                        if let Some(candidate) = resolve_shortcut_target_path(&current, &raw_target)
                        {
                            steps.push(format!(
                                "Shortcut {} -> {}",
                                current.display(),
                                candidate.display()
                            ));
                            let key = candidate.to_string_lossy().to_ascii_lowercase();
                            if visited.insert(key) {
                                current = candidate;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        let canonical = std::fs::canonicalize(&current).unwrap_or_else(|_| current.clone());
        let final_path = strip_windows_verbatim_prefix(canonical);
        if final_path != current && !steps.iter().any(|s| s.ends_with(&final_path.display().to_string())) {
            steps.push(format!("Canonical path {} -> {}", current.display(), final_path.display()));
        }
        return Ok(ResolvedTarget {
            was_redirected: !steps.is_empty(),
            original_path: original,
            resolved_path: final_path,
            is_directory: false,
            resolution_steps: steps,
            shortcut_target_raw,
            shortcut_args,
            shortcut_bytes,
        });
    }

    Err(format!(
        "Exceeded maximum shortcut/symlink resolution depth for '{}'.",
        original.display()
    ))
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let text = path.to_string_lossy();
        if let Some(stripped) = text.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{stripped}"));
        }
        if let Some(stripped) = text.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn resolve_macos_app_bundle(dir: &Path) -> Option<PathBuf> {
    if dir.extension().and_then(|e| e.to_str()) != Some("app") {
        return None;
    }
    let macos_dir = dir.join("Contents").join("MacOS");
    if !macos_dir.is_dir() {
        return None;
    }
    let info_plist = dir.join("Contents").join("Info.plist");
    if let Ok(plist_text) = std::fs::read_to_string(&info_plist)
        && let Some(key_idx) = plist_text.find("<key>CFBundleExecutable</key>")
        && let Some(open_rel) = plist_text[key_idx..].find("<string>")
        && let Some(close_rel) = plist_text[key_idx + open_rel + 8..].find("</string>")
    {
        let exe_name = plist_text[key_idx + open_rel + 8..key_idx + open_rel + 8 + close_rel].trim();
        let candidate = macos_dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    std::fs::read_dir(macos_dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.is_file())
}

fn resolve_shortcut_target_path(shortcut_file: &Path, raw_target: &str) -> Option<PathBuf> {
    let expanded = expand_path_env(raw_target);
    let lower = expanded.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return None;
    }
    if let Some(file_uri) = lower.strip_prefix("file:///") {
        let candidate = PathBuf::from(file_uri);
        if candidate.exists() {
            return Some(candidate);
        }
    }

    let direct = PathBuf::from(&expanded);
    if direct.exists() {
        return Some(direct);
    }
    if !direct.is_absolute()
        && let Some(parent) = shortcut_file.parent()
    {
        let relative = parent.join(&expanded);
        if relative.exists() {
            return Some(relative);
        }
    }
    resolve_on_path(&expanded)
}

fn resolve_on_path(bin_name: &str) -> Option<PathBuf> {
    let trimmed = bin_name.trim().trim_matches('"');
    if trimmed.contains('/') || trimmed.contains('\\') {
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(trimmed);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(target_os = "windows")]
        if Path::new(trimmed).extension().is_none() {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{trimmed}.{ext}"));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn resolve_lnk_via_wsh(lnk_path: &Path) -> Option<String> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let escaped = lnk_path.display().to_string().replace('\'', "''");
    let script = format!(
        "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{escaped}'); if($s.TargetPath){{$s.TargetPath}}"
    );
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script]);
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let output_text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if output_text.is_empty() { None } else { Some(output_text) }
}

/// Resolves `raw_path` across symlinks and shortcuts, returning a clean executable path for OS rules.
pub fn resolve_target_executable_string(raw_path: &str) -> String {
    let path = Path::new(raw_path.trim().trim_matches('"'));
    match resolve_scan_target(path) {
        Ok(res) => res.resolved_path.to_string_lossy().into_owned(),
        Err(_) => raw_path.trim().trim_matches('"').to_string(),
    }
}

/// Scans a local path (file, symlink, shortcut `.lnk`/`.desktop`, `.app`, or directory tree) using default settings.
pub fn scan_disk_target(scanner: &Scanner, raw_path: &Path) -> Result<ScanReport, String> {
    scan_disk_target_with_config(scanner, raw_path, &ScanToolConfig::default())
}

/// Scans a local path with user-configured depth presets and external tool checks.
pub fn scan_disk_target_with_config(
    scanner: &Scanner,
    raw_path: &Path,
    config: &ScanToolConfig,
) -> Result<ScanReport, String> {
    let resolved = resolve_scan_target(raw_path)?;

    let mut extra_shortcut_findings: Vec<Finding> = Vec::new();
    for (sc_name, sc_bytes) in &resolved.shortcut_bytes {
        let sc_report = scanner.scan_bytes_with_config(sc_name, sc_bytes, None, &[], config);
        for finding in sc_report.findings {
            if finding.severity != Severity::Info {
                extra_shortcut_findings.push(finding);
            }
        }
    }

    let mut report = if resolved.is_directory {
        let mut entries = Vec::new();
        let mut visited_dirs = HashSet::new();
        collect_directory_tree(
            &resolved.resolved_path,
            &resolved.resolved_path,
            &mut visited_dirs,
            &mut entries,
        );
        let name = resolved
            .resolved_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| resolved.resolved_path.to_string_lossy().into_owned());
        let mut rep = scanner.scan_virtual_tree_with_config(
            &name,
            &entries,
            read_download_origin(&resolved.original_path),
            config,
        );
        let pkg_list = extract_repo_packages(&entries);
        run_external_repo_checks(&mut rep, &pkg_list, config);
        rep
    } else {
        let origin = read_download_origin(&resolved.resolved_path)
            .or_else(|| read_download_origin(&resolved.original_path));
        let name = resolved
            .resolved_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| resolved.resolved_path.to_string_lossy().into_owned());
        let mut rep = scanner.scan_file_path_with_config(
            &name,
            &resolved.resolved_path,
            origin,
            &[],
            config,
        )?;
        run_external_file_checks(&mut rep, &resolved.resolved_path, config);
        rep
    };

    if !extra_shortcut_findings.is_empty() {
        for finding in &extra_shortcut_findings {
            report
                .reasons
                .insert(0, format!("{}: {}", finding.title, finding.detail));
            if matches!(finding.severity, Severity::High | Severity::Medium)
                && report.verdict == Verdict::NoThreatsFound
            {
                report.verdict = Verdict::Suspicious;
            }
            if finding.severity == Severity::Malicious {
                report.verdict = Verdict::KnownMalicious;
            }
        }
        report.findings.extend(extra_shortcut_findings);
    }

    if resolved.was_redirected {
        let chain_summary = resolved.resolution_steps.join(" | ");
        let resolved_str = resolved.resolved_path.to_string_lossy().into_owned();
        report.reasons.insert(
            0,
            format!(
                "Resolved link target: {} -> {}",
                resolved.original_path.display(),
                resolved_str
            ),
        );
        report.findings.push(Finding {
            id: "RESOLVED_LINK_TARGET".to_string(),
            severity: Severity::Info,
            category: "resolution".to_string(),
            title: "Followed shortcut or symlink to real target".to_string(),
            detail: chain_summary.clone(),
            path: resolved_str.clone(),
        });
        report.origin_hint = Some(match report.origin_hint.take() {
            Some(existing) => format!("{chain_summary} | Origin: {existing}"),
            None => chain_summary,
        });
    } else if report.origin_hint.is_none() {
        report.origin_hint = Some(resolved.resolved_path.to_string_lossy().into_owned());
    }

    Ok(report)
}

fn sanitize_download_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("downloaded_target")
        .split(['?', '#'])
        .next()
        .unwrap_or("downloaded_target")
        .trim()
        .trim_matches('"');
    let clean: String = base
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "downloaded_target.bin".to_string()
    } else {
        clean
    }
}

fn filename_from_content_disposition(header: &str) -> Option<String> {
    for part in header.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("filename=")
            .or_else(|| trimmed.strip_prefix("FILENAME="))
        {
            return Some(sanitize_download_filename(rest.trim_matches('"')));
        }
    }
    None
}

struct TempDownloadGuard(PathBuf);

impl Drop for TempDownloadGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Inspects an HTTP/HTTPS URL AND fetches remote downloadable payloads (such as `.exe`, `.msi`, `.zip`, `.apk`)
/// into an unexecuted temporary quarantine scan file so the actual target binary is analyzed locally.
pub fn scan_url_with_config(
    scanner: &Scanner,
    raw_url: &str,
    config: &ScanToolConfig,
) -> Result<ScanReport, String> {
    let mut url_report = scanner.scan_url(raw_url)?;
    let url = url_report.target_name.clone();
    let path_part = url
        .split(['?', '#'])
        .next()
        .unwrap_or(&url)
        .to_ascii_lowercase();

    let downloadable_suffixes = [
        ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".apk", ".apks", ".xapk",
        ".ipa", ".dmg", ".pkg", ".deb", ".rpm", ".appimage", ".run", ".sh", ".zip", ".tar",
        ".tar.gz", ".tgz", ".gz", ".7z", ".rar", ".iso", ".dll",
    ];
    let url_claims_file = downloadable_suffixes.iter().any(|ext| path_part.ends_with(ext));

    let agent: Agent = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(120)))
        .max_redirects(5)
        .http_status_as_error(false)
        .build()
        .into();

    let response = match agent
        .get(&url)
        .header("User-Agent", "Mozilla/5.0 VibeGuard-Scanner/0.1")
        .call()
    {
        Ok(res) => res,
        Err(err) => {
            url_report.tool_checks.push(ToolCheckResult {
                id: "url_download".to_string(),
                label: "Remote File Fetch & Scan".to_string(),
                description: "Downloads remote installers or files safely without executing them.".to_string(),
                status: "unavailable".to_string(),
                summary: format!("Could not download target for binary scan ({err}); inspected link structure only."),
            });
            return Ok(url_report);
        }
    };

    let status_code = response.status().as_u16();
    if status_code >= 400 {
        url_report.tool_checks.push(ToolCheckResult {
            id: "url_download".to_string(),
            label: "Remote File Fetch & Scan".to_string(),
            description: "Downloads remote installers or files safely without executing them.".to_string(),
            status: "unavailable".to_string(),
            summary: format!("Server returned HTTP {status_code}; inspected link structure only."),
        });
        return Ok(url_report);
    }

    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let disposition_name = response
        .headers()
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .and_then(filename_from_content_disposition);

    let is_html_type =
        content_type.contains("text/html") || content_type.contains("application/xhtml+xml");

    const MAX_REMOTE_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let url_leaf = sanitize_download_filename(url.split('/').next_back().unwrap_or("target.bin"));
    let file_label = disposition_name.unwrap_or(url_leaf);
    let temp_path = std::env::temp_dir().join(format!(
        "vibeguard-url-{}-{stamp}-{file_label}",
        std::process::id()
    ));
    let _cleanup_guard = TempDownloadGuard(temp_path.clone());

    let mut file = std::fs::File::create(&temp_path)
        .map_err(|err| format!("Failed creating temporary scan file: {err}"))?;
    let mut reader = response.into_body().into_reader();
    let mut buf = [0u8; 64 * 1024];
    let mut sniff_head = Vec::with_capacity(512);
    let mut total_written: u64 = 0;
    let mut download_truncated = false;
    loop {
        let read_n = reader
            .read(&mut buf)
            .map_err(|err| format!("Failed reading remote payload: {err}"))?;
        if read_n == 0 {
            break;
        }
        if sniff_head.len() < 512 {
            let take = (512 - sniff_head.len()).min(read_n);
            sniff_head.extend_from_slice(&buf[..take]);
        }
        let next_total = total_written.saturating_add(read_n as u64);
        if next_total > MAX_REMOTE_DOWNLOAD_BYTES {
            download_truncated = true;
            break;
        }
        file.write_all(&buf[..read_n])
            .map_err(|err| format!("Failed buffering remote payload: {err}"))?;
        total_written = next_total;
    }
    let _ = file.flush();
    drop(file);

    let head_text = String::from_utf8_lossy(&sniff_head).trim_start().to_ascii_lowercase();
    let looks_like_html_body = is_html_type
        && (head_text.starts_with("<!doctype html") || head_text.starts_with("<html"));
    let is_webpage_only = looks_like_html_body || (is_html_type && !url_claims_file);

    if is_webpage_only {
        if url_claims_file {
            url_report.findings.push(Finding {
                id: "URL_HTML_NOT_EXECUTABLE".to_string(),
                severity: Severity::High,
                category: "url_deception".to_string(),
                title: "Download link served an HTML webpage instead of the expected file".to_string(),
                detail: "The URL ends in an executable or installer extension, but the server returned an HTML webpage instead of a program binary.".to_string(),
                path: url.clone(),
            });
            recompute_report_verdict(&mut url_report);
        }
        url_report.tool_checks.push(ToolCheckResult {
            id: "url_download".to_string(),
            label: "Remote File Fetch & Scan".to_string(),
            description: "Checks whether a web link points to a webpage or downloadable file.".to_string(),
            status: "clean".to_string(),
            summary: "Target is an HTML webpage rather than a downloadable file.".to_string(),
        });
        return Ok(url_report);
    }

    let mut file_report = scanner.scan_file_path_with_config(
        &file_label,
        &temp_path,
        Some(format!("Downloaded from {url}")),
        &[],
        config,
    )?;
    run_external_file_checks(&mut file_report, &temp_path, config);

    // Preserve URL structure check results and elevate any dangerous URL warnings (spoof/HTTP binary).
    for tc in url_report.tool_checks {
        if !file_report.tool_checks.iter().any(|existing| existing.id == tc.id) {
            file_report.tool_checks.push(tc);
        }
    }
    file_report.tool_checks.push(ToolCheckResult {
        id: "url_download".to_string(),
        label: "Remote File Fetch & Scan".to_string(),
        description: "Downloads remote installers or files safely without executing them.".to_string(),
        status: if download_truncated { "warning" } else { "clean" }.to_string(),
        summary: if download_truncated {
            format!("Downloaded first 512 MB of '{file_label}' and scanned locally without executing.")
        } else {
            format!("Downloaded '{file_label}' ({total_written} bytes) and inspected full file locally.")
        },
    });
    for url_finding in url_report.findings {
        if matches!(
            url_finding.severity,
            Severity::Malicious | Severity::High | Severity::Medium
        ) {
            file_report.findings.push(url_finding);
        }
    }
    if download_truncated && file_report.truncated_reason.is_none() {
        file_report.truncated_reason =
            Some("Remote file exceeded the 512 MB download scan cap.".to_string());
    }
    recompute_report_verdict(&mut file_report);
    Ok(file_report)
}

fn collect_directory_tree(
    root: &Path,
    dir: &Path,
    visited_dirs: &mut HashSet<PathBuf>,
    out: &mut Vec<VirtualEntry>,
) {
    if out.len() >= 2048 {
        return;
    }
    let canonical_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited_dirs.insert(canonical_dir) {
        return;
    }
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        if out.len() >= 2048 {
            break;
        }
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if matches!(
            name.as_ref(),
            ".git"
                | ".toolchain"
                | ".gradle"
                | "__pycache__"
                | "target"
                | "node_modules"
                | "dist"
                | "build"
                | ".venv"
        ) {
            continue;
        }
        if path.is_dir() {
            if let Some(app_bin) = resolve_macos_app_bundle(&path) {
                if let Ok(meta) = std::fs::metadata(&app_bin)
                    && meta.len() <= 512 * 1024
                    && let Ok(data) = std::fs::read(&app_bin)
                {
                    let rel = app_bin
                        .strip_prefix(root)
                        .unwrap_or(&app_bin)
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.push(VirtualEntry { path: rel, data });
                }
            } else {
                collect_directory_tree(root, &path, visited_dirs, out);
            }
        } else if path.is_file() || std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            let target_file = match resolve_scan_target(&path) {
                Ok(res) if !res.is_directory => res.resolved_path,
                Ok(_) => {
                    collect_directory_tree(root, &path, visited_dirs, out);
                    continue;
                }
                _ => path.clone(),
            };
            let max_entry_bytes = if matches!(name.as_ref(), "package-lock.json" | "Cargo.lock") {
                2 * 1024 * 1024
            } else {
                512 * 1024
            };
            if let Ok(meta) = std::fs::metadata(&target_file)
                && meta.len() <= max_entry_bytes
                && let Ok(data) = std::fs::read(&target_file)
            {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(VirtualEntry { path: rel, data });
            }
        }
    }
}

fn is_exact_semver(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with(['^', '~', '>', '<', '*', '=', ' '])
        && !trimmed.contains("||")
        && trimmed.chars().next().is_some_and(|ch| ch.is_ascii_digit())
}

fn extract_npm_lock_versions(lock_text: &str) -> BTreeMap<String, (String, bool)> {
    let mut locked = BTreeMap::new();
    let Ok(json) = serde_json::from_str::<serde_json::Value>(lock_text) else {
        return locked;
    };
    if let Some(packages_map) = json["packages"].as_object() {
        for (pkg_path, info) in packages_map {
            if !pkg_path.starts_with("node_modules/") {
                continue;
            }
            let pkg_name = pkg_path.rsplit("node_modules/").next().unwrap_or("");
            if pkg_name.is_empty() {
                continue;
            }
            if let Some(ver) = info["version"].as_str() {
                let is_dev = info["dev"].as_bool().unwrap_or(false)
                    || info["devOptional"].as_bool().unwrap_or(false);
                locked.insert(pkg_name.to_string(), (ver.to_string(), is_dev));
            }
        }
    }
    if locked.is_empty()
        && let Some(deps_map) = json["dependencies"].as_object()
    {
        for (pkg_name, info) in deps_map {
            if let Some(ver) = info["version"].as_str() {
                let is_dev = info["dev"].as_bool().unwrap_or(false);
                locked.insert(pkg_name.clone(), (ver.to_string(), is_dev));
            }
        }
    }
    locked
}

fn extract_repo_packages(entries: &[VirtualEntry]) -> Vec<RepoPackageQuery> {
    let mut npm_locks: BTreeMap<String, BTreeMap<String, (String, bool)>> = BTreeMap::new();
    for entry in entries {
        let lower = entry.path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or(&lower);
        if name == "package-lock.json"
            && let Ok(text) = std::str::from_utf8(&entry.data)
        {
            let dir_key = entry
                .path
                .rsplit_once('/')
                .map(|(dir, _)| dir.to_string())
                .unwrap_or_default();
            npm_locks.insert(dir_key, extract_npm_lock_versions(text));
        }
    }

    let mut pkgs: Vec<RepoPackageQuery> = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();

    for entry in entries {
        if pkgs.len() >= 25 {
            break;
        }
        let lower = entry.path.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or(&lower);
        let Ok(text) = std::str::from_utf8(&entry.data) else {
            continue;
        };
        if name == "package.json"
            && let Ok(json) = serde_json::from_str::<serde_json::Value>(text)
        {
            let dir_key = entry
                .path
                .rsplit_once('/')
                .map(|(dir, _)| dir.to_string())
                .unwrap_or_default();
            let lock_map = npm_locks.get(&dir_key);
            for (section, default_dev) in [("dependencies", false), ("devDependencies", true)] {
                if let Some(map) = json[section].as_object() {
                    for (pkg, ver_val) in map {
                        if pkgs.len() >= 25 || pkg.trim().is_empty() {
                            break;
                        }
                        if let Some((locked_ver, locked_dev)) = lock_map.and_then(|m| m.get(pkg)) {
                            let is_dev = default_dev || *locked_dev;
                            if seen.insert(("npm".to_string(), pkg.clone(), locked_ver.clone())) {
                                pkgs.push(RepoPackageQuery {
                                    ecosystem: "npm".to_string(),
                                    name: pkg.clone(),
                                    version: locked_ver.clone(),
                                    is_dev,
                                });
                            }
                        } else if !default_dev
                            && let Some(raw_ver) = ver_val.as_str()
                            && is_exact_semver(raw_ver)
                            && seen.insert(("npm".to_string(), pkg.clone(), raw_ver.trim().to_string()))
                        {
                            pkgs.push(RepoPackageQuery {
                                ecosystem: "npm".to_string(),
                                name: pkg.clone(),
                                version: raw_ver.trim().to_string(),
                                is_dev: false,
                            });
                        }
                    }
                }
            }
        } else if name == "requirements.txt" {
            for line in text.lines() {
                let clean = line.trim();
                if clean.is_empty() || clean.starts_with('#') {
                    continue;
                }
                if let Some((pkg, ver)) = clean.split_once("==")
                    && seen.insert(("PyPI".to_string(), pkg.trim().to_string(), ver.trim().to_string()))
                {
                    pkgs.push(RepoPackageQuery {
                        ecosystem: "PyPI".to_string(),
                        name: pkg.trim().to_string(),
                        version: ver.trim().to_string(),
                        is_dev: false,
                    });
                }
                if pkgs.len() >= 25 {
                    break;
                }
            }
        }
    }
    pkgs
}
