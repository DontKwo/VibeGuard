use sha2::{Digest, Sha256};

use crate::parsers::shannon_entropy;
use crate::types::{ContentKind, EngineProfile, Finding, ScanReport, Severity, ToolCheckResult, Verdict};

const EXECUTABLE_URL_SUFFIXES: &[&str] = &[
    ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".apk", ".apks", ".xapk",
    ".dmg", ".pkg", ".deb", ".rpm", ".appimage", ".run", ".sh",
];

const SHORTENER_HOSTS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "v.gd",
    "ow.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
];

/// Normalizes an HTTP(S) URL for static inspection and hashing.
pub fn normalize_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter a URL to inspect.".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err("URL must begin with http:// or https://.".to_string());
    }
    Ok(trimmed.to_string())
}

/// Inspects an HTTP/HTTPS URL statically for deception, plaintext binary delivery, and host anomalies.
pub fn inspect_web_url(raw_url: &str, profile: EngineProfile) -> Result<ScanReport, String> {
    let url = normalize_url(raw_url)?;
    let bytes = url.as_bytes();
    let sha256 = hex::encode(Sha256::digest(bytes));
    let blake3 = blake3::hash(bytes).to_hex().to_string();

    let mut findings: Vec<Finding> = Vec::new();
    let lower = url.to_ascii_lowercase();

    let (scheme, after_scheme) = if let Some(rest) = url.strip_prefix("https://").or_else(|| url.strip_prefix("HTTPS://")) {
        ("https", rest)
    } else if let Some(rest) = url.strip_prefix("http://").or_else(|| url.strip_prefix("HTTP://")) {
        ("http", rest)
    } else {
        ("other", url.as_str())
    };

    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let path_and_query = &after_scheme[authority.len()..];
    let path_only = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();

    if authority.contains('@') {
        findings.push(Finding {
            id: "URL_USERINFO_SPOOF".to_string(),
            severity: Severity::High,
            category: "url_deception".to_string(),
            title: "URL contains embedded '@' userinfo segment".to_string(),
            detail: "Attackers abuse userinfo syntax (https://trusted.com@evil.host) to disguise the destination domain.".to_string(),
            path: url.clone(),
        });
    }

    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host_no_port = if host_port.starts_with('[') {
        host_port.trim_start_matches('[').split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host_lower = host_no_port.to_ascii_lowercase();

    if host_lower.contains("xn--") {
        findings.push(Finding {
            id: "URL_PUNYCODE_IDN".to_string(),
            severity: Severity::Medium,
            category: "url_deception".to_string(),
            title: "Internationalized Punycode domain detected".to_string(),
            detail: format!("Domain '{host_no_port}' uses Punycode encoding; inspect carefully for lookalike characters."),
            path: url.clone(),
        });
    }

    let is_ipv4_literal = !host_lower.is_empty()
        && host_lower.split('.').count() == 4
        && host_lower.split('.').all(|oct| oct.parse::<u8>().is_ok());
    let is_dword_or_octal_ip = !host_lower.is_empty()
        && (host_lower.parse::<u32>().is_ok()
            || (host_lower.starts_with('0')
                && host_lower.contains('.')
                && host_lower
                    .split('.')
                    .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))));
    let is_loopback = host_lower == "localhost" || host_lower == "127.0.0.1" || host_lower == "::1";
    let is_numeric_ip = is_ipv4_literal || is_dword_or_octal_ip || host_lower.starts_with("0x");

    if !host_no_port.is_ascii() {
        findings.push(Finding {
            id: "URL_HOMOGRAPH_HOST".to_string(),
            severity: Severity::High,
            category: "url_deception".to_string(),
            title: "Domain contains non-ASCII lookalike characters".to_string(),
            detail: format!("Host '{host_no_port}' mixes non-ASCII characters that may mimic a trusted domain."),
            path: url.clone(),
        });
    }

    if is_numeric_ip && !is_loopback {
        findings.push(Finding {
            id: "URL_RAW_IP_HOST".to_string(),
            severity: Severity::Medium,
            category: "url_host".to_string(),
            title: "URL points directly to a raw IP address".to_string(),
            detail: format!("Host '{host_no_port}' bypasses domain identity verification."),
            path: url.clone(),
        });
    }

    if path_and_query.to_ascii_lowercase().contains("-encodedcommand")
        || lower.contains("javascript:")
        || lower.contains("data:text/html")
    {
        findings.push(Finding {
            id: "URL_SCRIPT_SCHEME".to_string(),
            severity: Severity::High,
            category: "url_deception".to_string(),
            title: "Nested executable script or command payload in URL".to_string(),
            detail: "Contains embedded javascript:, HTML data payload, or encoded shell command inside the URL.".to_string(),
            path: url.clone(),
        });
    }

    if SHORTENER_HOSTS.iter().any(|s| host_lower == *s || host_lower.ends_with(&format!(".{s}"))) {
        findings.push(Finding {
            id: "URL_SHORTENER".to_string(),
            severity: Severity::Low,
            category: "url_redirect".to_string(),
            title: "URL uses a link shortener service".to_string(),
            detail: "Final destination is hidden behind a redirect; expand or review on VirusTotal before opening.".to_string(),
            path: url.clone(),
        });
    }

    let downloads_executable = EXECUTABLE_URL_SUFFIXES.iter().any(|ext| path_only.ends_with(ext));
    if scheme == "http" && !is_loopback {
        findings.push(Finding {
            id: "URL_UNENCRYPTED_HTTP".to_string(),
            severity: if downloads_executable || is_numeric_ip {
                Severity::High
            } else {
                Severity::Medium
            },
            category: "transport".to_string(),
            title: "Unencrypted HTTP URL (no TLS verification)".to_string(),
            detail: "Traffic over plain http:// can be tampered with in transit.".to_string(),
            path: url.clone(),
        });
    } else if downloads_executable {
        findings.push(Finding {
            id: "URL_EXECUTABLE_DOWNLOAD".to_string(),
            severity: Severity::Low,
            category: "download_target".to_string(),
            title: "URL directly targets an executable or installer".to_string(),
            detail: "Scan the downloaded file locally and on VirusTotal before launching.".to_string(),
            path: url.clone(),
        });
    }

    let has_high = findings.iter().any(|f| matches!(f.severity, Severity::High | Severity::Medium));
    let verdict = if findings.iter().any(|f| f.severity == Severity::Malicious) {
        Verdict::KnownMalicious
    } else if has_high {
        Verdict::Suspicious
    } else {
        Verdict::NoThreatsFound
    };

    let mut reasons: Vec<String> = findings
        .iter()
        .take(6)
        .map(|f| format!("{}: {}", f.title, f.detail))
        .collect();
    if reasons.is_empty() {
        reasons.push(format!(
            "HTTPS URL structure checked cleanly ({host_no_port}). Use VirusTotal URL lookup for live domain reputation."
        ));
    }

    let tool_checks = vec![ToolCheckResult {
        id: "url_structure".to_string(),
        label: "Website Link Structure Check".to_string(),
        description: "Checks web addresses for disguised links, unencrypted connections, and direct executable downloads.".to_string(),
        status: if has_high {
            "warning".to_string()
        } else {
            "clean".to_string()
        },
        summary: if has_high {
            format!("Flagged {} link warning(s) for review.", findings.len())
        } else {
            "Link format and HTTPS transport checked cleanly.".to_string()
        },
    }];

    Ok(ScanReport {
        target_name: url.clone(),
        verdict,
        reasons,
        detected_type: ContentKind::WebUrl,
        sha256,
        blake3,
        size_bytes: bytes.len() as u64,
        entropy: shannon_entropy(bytes),
        findings,
        binary_info: None,
        android_info: None,
        truncated_reason: None,
        engine_profile: profile,
        origin_hint: Some(url),
        build_files_detected: Vec::new(),
        tool_checks,
    })
}
