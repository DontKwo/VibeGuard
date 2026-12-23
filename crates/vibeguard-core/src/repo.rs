use crate::magic;
use crate::types::{ContentKind, Finding, Severity, VirtualEntry};

const BUILD_SCRIPT_NAMES: &[&str] = &[
    "package.json",
    "setup.py",
    "pyproject.toml",
    "cargo.toml",
    "makefile",
    "cmakelists.txt",
    "build.gradle",
    "build.gradle.kts",
    "install.sh",
    "install.ps1",
];

/// Inspects scripts, browser extension manifests, and macro-bearing markers.
pub fn inspect_script_or_manifest(
    path: &str,
    data: &[u8],
    kind: ContentKind,
    findings: &mut Vec<Finding>,
) {
    if kind == ContentKind::MacroDocument {
        findings.push(Finding {
            id: "DOC_MACRO_PRESENT".to_string(),
            severity: Severity::Medium,
            category: "macros".to_string(),
            title: "Document contains macros or OLE installer streams".to_string(),
            detail: "Embedded macro or OLE streams require review before opening.".to_string(),
            path: path.to_string(),
        });
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lower = text.to_ascii_lowercase();

    if lower.contains("-encodedcommand")
        || lower.contains("frombase64string")
        || (lower.contains("iex") && lower.contains("downloadstring"))
    {
        findings.push(Finding {
            id: "SCRIPT_OBFUSCATED_EXEC".to_string(),
            severity: Severity::High,
            category: "script".to_string(),
            title: "Obfuscated remote script execution pattern".to_string(),
            detail: "Contains encoded command or download-and-execute pattern.".to_string(),
            path: path.to_string(),
        });
    }

    if (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("|sh"))
    {
        findings.push(Finding {
            id: "SCRIPT_PIPE_SHELL".to_string(),
            severity: Severity::High,
            category: "script".to_string(),
            title: "Remote payload piped directly to shell".to_string(),
            detail: "Downloads remote content directly into a command interpreter.".to_string(),
            path: path.to_string(),
        });
    }

    if kind == ContentKind::BrowserExtension
        && (lower.contains("\"<all_urls>\"") || lower.contains("\"webrequestblocking\""))
    {
        findings.push(Finding {
            id: "EXT_BROAD_PERMISSIONS".to_string(),
            severity: Severity::Medium,
            category: "browser_extension".to_string(),
            title: "Broad browser extension permissions".to_string(),
            detail: "Extension requests access across all URLs or blocking webRequest.".to_string(),
            path: path.to_string(),
        });
    }

    inspect_text_secrets_if_utf8(path, data, findings);
}

/// Inspects an individual file inside a folder or source repository scan.
pub fn inspect_repo_entry(
    entry: &VirtualEntry,
    findings: &mut Vec<Finding>,
    build_files_detected: &mut Vec<String>,
) {
    let lower_path = entry.path.to_ascii_lowercase();
    let file_name = lower_path.rsplit('/').next().unwrap_or(&lower_path);

    if BUILD_SCRIPT_NAMES.contains(&file_name) || lower_path.contains(".github/workflows/") {
        build_files_detected.push(entry.path.clone());
    }

    let kind = magic::detect_content_kind(&entry.path, &entry.data);
    if matches!(
        kind,
        ContentKind::WindowsPe
            | ContentKind::LinuxElf
            | ContentKind::MacOsMachO
            | ContentKind::AndroidApk
    ) {
        findings.push(Finding {
            id: "REPO_COMMITTED_BINARY".to_string(),
            severity: Severity::Medium,
            category: "repo_binary".to_string(),
            title: "Committed executable binary in source tree".to_string(),
            detail: format!("Detected {kind:?} binary inside repository path."),
            path: entry.path.clone(),
        });
    }

    if file_name == "package.json"
        && let Ok(text) = std::str::from_utf8(&entry.data)
        && let Ok(json) = serde_json::from_str::<serde_json::Value>(text)
        && let Some(scripts) = json.get("scripts").and_then(|val| val.as_object())
    {
        for hook in ["preinstall", "install", "postinstall", "prepare"] {
            if let Some(cmd) = scripts.get(hook).and_then(|val| val.as_str()) {
                findings.push(Finding {
                    id: "REPO_NPM_INSTALL_HOOK".to_string(),
                    severity: Severity::Medium,
                    category: "install_hook".to_string(),
                    title: format!("Package install hook `{hook}` present"),
                    detail: format!("Hook runs `{cmd}` automatically during package installation."),
                    path: entry.path.clone(),
                });
            }
        }
    }

    if lower_path.contains(".github/workflows/")
        && let Ok(text) = std::str::from_utf8(&entry.data)
    {
        let lower = text.to_ascii_lowercase();
        if lower.contains("pull_request_target") {
            findings.push(Finding {
                id: "CI_PR_TARGET".to_string(),
                severity: Severity::Medium,
                category: "ci_config".to_string(),
                title: "Workflow uses pull_request_target trigger".to_string(),
                detail: "pull_request_target runs with write/secret context if untrusted code is checked out.".to_string(),
                path: entry.path.clone(),
            });
        }
    }

    inspect_script_or_manifest(&entry.path, &entry.data, kind, findings);
}

/// Scans UTF-8 text for exposed secrets and private keys.
pub fn inspect_text_secrets_if_utf8(path: &str, data: &[u8], findings: &mut Vec<Finding>) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let pem_headers = [
        ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat(),
        ["-----BEGIN ", "OPENSSH PRIVATE KEY-----"].concat(),
        ["-----BEGIN ", "EC PRIVATE KEY-----"].concat(),
    ];
    if pem_headers.iter().any(|marker| text.contains(marker)) {
        findings.push(Finding {
            id: "SECRET_PRIVATE_KEY".to_string(),
            severity: Severity::High,
            category: "secrets".to_string(),
            title: "Private cryptographic key material detected".to_string(),
            detail: "PEM private key header found inside scanned content.".to_string(),
            path: path.to_string(),
        });
    }

    if has_prefixed_token(text, "AKIA", 16) || has_prefixed_token(text, "ghp_", 20) {
        findings.push(Finding {
            id: "SECRET_API_TOKEN".to_string(),
            severity: Severity::High,
            category: "secrets".to_string(),
            title: "Potential exposed cloud or git token".to_string(),
            detail: "Matched high-confidence token prefix pattern.".to_string(),
            path: path.to_string(),
        });
    }
}

fn has_prefixed_token(text: &str, prefix: &str, min_suffix: usize) -> bool {
    let mut rest = text;
    while let Some(idx) = rest.find(prefix) {
        let after = &rest[idx + prefix.len()..];
        let count = after.chars().take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_').count();
        if count >= min_suffix {
            return true;
        }
        rest = after;
    }
    false
}
