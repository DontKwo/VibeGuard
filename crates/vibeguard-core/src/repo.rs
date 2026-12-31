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

const TRUSTED_HTTPS_INSTALL_HOSTS: &[&str] = &[
    "https://astral.sh/",
    "https://sh.rustup.rs",
    "https://ollama.com/",
    "https://tailscale.com/",
    "https://raw.githubusercontent.com/homebrew/",
    "https://get.docker.com",
];

/// Returns true for documentation/prose files that are non-executable text references.
pub fn is_non_executable_doc(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    lower.ends_with(".md")
        || lower.ends_with(".mdx")
        || lower.ends_with(".rst")
        || lower.ends_with(".adoc")
        || name == "license"
        || name.starts_with("license.")
}

fn is_script_or_ci_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    [
        ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".hta", ".py", ".js",
        ".mjs", ".cjs",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
        || lower.contains(".github/workflows/")
        || name == "makefile"
}

pub fn is_test_source_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let is_code_ext = [
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".kt", ".kts",
        ".java", ".cs", ".cpp", ".cc", ".c", ".h", ".hpp",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext));
    if !is_code_ext {
        return false;
    }
    lower.contains("/tests/")
        || lower.contains("\\tests\\")
        || lower.contains("/test/")
        || lower.contains("_test.")
        || lower.contains("_tests.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
}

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

    if kind == ContentKind::Script || is_script_or_ci_path(path) {
        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let has_ps_encoded = lower.contains("powershell")
                && (lower.contains("-encodedcommand ")
                    || lower.contains("-enc ")
                    || lower.contains("-ec "));
            let has_eval_b64 = (lower.contains("iex") || lower.contains("invoke-expression"))
                && (lower.contains("frombase64string") || lower.contains("downloadstring"));
            if has_ps_encoded || has_eval_b64 {
                findings.push(Finding {
                    id: "SCRIPT_OBFUSCATED_EXEC".to_string(),
                    severity: Severity::High,
                    category: "script".to_string(),
                    title: "Obfuscated remote script execution pattern".to_string(),
                    detail: "Contains PowerShell encoded execution or download-and-eval invocation.".to_string(),
                    path: path.to_string(),
                });
                break;
            }
        }

        inspect_pipe_to_shell(path, text, findings);
    }

    let lower_full = text.to_ascii_lowercase();
    if kind == ContentKind::BrowserExtension
        && (lower_full.contains("\"<all_urls>\"") || lower_full.contains("\"webrequestblocking\""))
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

fn inspect_pipe_to_shell(path: &str, text: &str, findings: &mut Vec<Finding>) {
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        let lower = trimmed.to_ascii_lowercase();
        let fetches = lower.contains("curl ") || lower.contains("wget ");
        let pipes_shell =
            lower.contains("| sh") || lower.contains("| bash") || lower.contains("|sh") || lower.contains("|bash");
        if !(fetches && pipes_shell) {
            continue;
        }
        // Skip analyzer string literals and comment lines cleanly.
        if lower.contains(".contains(") || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let trusted_installer = TRUSTED_HTTPS_INSTALL_HOSTS
            .iter()
            .any(|host| lower.contains(host));
        let insecure_transport = lower.contains("http://") || lower.contains(" -k ") || lower.contains("--insecure");
        if trusted_installer && !insecure_transport {
            findings.push(Finding {
                id: "SCRIPT_HTTPS_INSTALLER".to_string(),
                severity: Severity::Low,
                category: "script".to_string(),
                title: "Installer downloads vendor setup script over HTTPS".to_string(),
                detail: "Executes an official HTTPS vendor bootstrap script; inspect upstream URL before running.".to_string(),
                path: path.to_string(),
            });
        } else {
            findings.push(Finding {
                id: "SCRIPT_PIPE_SHELL".to_string(),
                severity: Severity::High,
                category: "script".to_string(),
                title: "Remote payload piped directly to shell".to_string(),
                detail: "Downloads remote content from an unverified URL straight into a command interpreter.".to_string(),
                path: path.to_string(),
            });
        }
        break;
    }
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

    if is_non_executable_doc(&entry.path) {
        inspect_text_secrets_if_utf8(&entry.path, &entry.data, findings);
        return;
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

    if is_test_source_path(&entry.path) {
        inspect_text_secrets_if_utf8(&entry.path, &entry.data, findings);
        return;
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

    if has_prefixed_token(text, "AKIA", 16)
        || has_prefixed_token(text, "ghp_", 20)
        || has_prefixed_token(text, "github_pat_", 24)
        || has_prefixed_token(text, "sk_live_", 20)
        || has_prefixed_token(text, "xoxb-", 20)
    {
        findings.push(Finding {
            id: "SECRET_API_TOKEN".to_string(),
            severity: Severity::High,
            category: "secrets".to_string(),
            title: "Potential exposed cloud, payment, or git token".to_string(),
            detail: "Matched high-confidence API token prefix pattern.".to_string(),
            path: path.to_string(),
        });
    }

    if let Some(file_name) = path.rsplit(['/', '\\']).next() {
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
                title: "Filename disguises an executable as a document or image".to_string(),
                detail: format!("'{file_name}' ends in a runnable extension hidden after a harmless extension."),
                path: path.to_string(),
            });
        }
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
