use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use serde::{Deserialize, Serialize};
use ureq::Agent;
use vibeguard_core::recompute_report_verdict;
use vibeguard_core::types::{Finding, ScanReport, ScanToolConfig, Severity, ToolCheckResult};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Metadata about each external or built-in checking tool exposed in Custom Scan settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalToolAvailability {
    pub id: String,
    pub label: String,
    pub description: String,
    pub category: String,
    pub available: bool,
    pub requires_network: bool,
    pub availability_note: String,
}

fn find_windows_defender_cli() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        for env_key in ["ProgramFiles", "ProgramW6432"] {
            if let Some(root) = std::env::var_os(env_key) {
                let candidate = Path::new(&root)
                    .join("Windows Defender")
                    .join("MpCmdRun.exe");
                if candidate.is_file() {
                    return Some(candidate.to_string_lossy().into_owned());
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

fn find_clamav_cli() -> Option<String> {
    for bin in ["clamdscan", "clamscan"] {
        let mut cmd = Command::new(bin);
        cmd.arg("--version");
        #[cfg(target_os = "windows")]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            return Some(bin.to_string());
        }
    }
    None
}

/// Reports which optional local & online checking tools are available on this device.
pub fn detect_external_tools() -> Vec<ExternalToolAvailability> {
    let defender = find_windows_defender_cli();
    let clamav = find_clamav_cli();
    vec![
        ExternalToolAvailability {
            id: "yara_x".to_string(),
            label: "Malware Pattern Rules (YARA-X)".to_string(),
            description: "Checks files for known harmful script patterns, ransomware commands, and droppers.".to_string(),
            category: "local".to_string(),
            available: true,
            requires_network: false,
            availability_note: "Built in".to_string(),
        },
        ExternalToolAvailability {
            id: "binary_audit".to_string(),
            label: "App Structure & Tamper Check".to_string(),
            description: "Inspects program structure, Android permissions, and suspicious system hooks.".to_string(),
            category: "local".to_string(),
            available: true,
            requires_network: false,
            availability_note: "Built in".to_string(),
        },
        ExternalToolAvailability {
            id: "archive_unpack".to_string(),
            label: "Archive & Installer Unpacker".to_string(),
            description: "Looks inside ZIP, TAR, and installer packages safely without opening them.".to_string(),
            category: "local".to_string(),
            available: true,
            requires_network: false,
            availability_note: "Built in".to_string(),
        },
        ExternalToolAvailability {
            id: "secret_audit".to_string(),
            label: "Build Script & Password Leak Check".to_string(),
            description: "Catches hidden install commands and exposed keys inside code folders.".to_string(),
            category: "local".to_string(),
            available: true,
            requires_network: false,
            availability_note: "Built in".to_string(),
        },
        ExternalToolAvailability {
            id: "authenticode".to_string(),
            label: "Digital Publisher Verification".to_string(),
            description: "Verifies whether an app's publisher certificate is valid and trusted by Windows or macOS.".to_string(),
            category: "local".to_string(),
            available: cfg!(any(target_os = "windows", target_os = "macos")),
            requires_network: false,
            availability_note: if cfg!(any(target_os = "windows", target_os = "macos")) {
                "OS built-in trust check".to_string()
            } else {
                "Windows / macOS only".to_string()
            },
        },
        ExternalToolAvailability {
            id: "defender_cli".to_string(),
            label: "Microsoft Defender Second Opinion".to_string(),
            description: "Runs Windows Defender offline definitions quietly on the file without modifying it.".to_string(),
            category: "local_external".to_string(),
            available: defender.is_some(),
            requires_network: false,
            availability_note: if defender.is_some() {
                "Installed on this PC".to_string()
            } else {
                "Windows Defender not detected".to_string()
            },
        },
        ExternalToolAvailability {
            id: "clamav_cli".to_string(),
            label: "ClamAV Antivirus Engine".to_string(),
            description: "Scans with open-source ClamAV malware signatures if installed on your computer.".to_string(),
            category: "local_external".to_string(),
            available: clamav.is_some(),
            requires_network: false,
            availability_note: clamav
                .map(|bin| format!("Installed ({bin})"))
                .unwrap_or_else(|| "Optional install (not found on PATH)".to_string()),
        },
        ExternalToolAvailability {
            id: "circl_hashlookup".to_string(),
            label: "CIRCL Known-Software Lookup".to_string(),
            description: "Checks the file's fingerprint (never uploading the file) against known official OS and app releases.".to_string(),
            category: "online".to_string(),
            available: true,
            requires_network: true,
            availability_note: "Free public lookup (hash only)".to_string(),
        },
        ExternalToolAvailability {
            id: "osv_dev".to_string(),
            label: "OSV.dev Vulnerability Database".to_string(),
            description: "Checks open-source project dependencies in folders against known security flaws.".to_string(),
            category: "online".to_string(),
            available: true,
            requires_network: true,
            availability_note: "Free public lookup (package names only)".to_string(),
        },
        ExternalToolAvailability {
            id: "virustotal".to_string(),
            label: "VirusTotal Cloud Check".to_string(),
            description: "Looks up the file hash or web link across 70+ security vendors (if API key saved).".to_string(),
            category: "online".to_string(),
            available: true,
            requires_network: true,
            availability_note: "Direct link free; inline scores use optional API key".to_string(),
        },
    ]
}

/// Runs configured external local and online checks against a file on disk cleanly.
pub fn run_external_file_checks(
    report: &mut ScanReport,
    disk_path: &Path,
    config: &ScanToolConfig,
) {
    if config.use_authenticode {
        run_authenticode_check(report, disk_path);
    }
    if config.use_defender_cli {
        run_defender_cli_check(report, disk_path);
    }
    if config.use_clamav_cli {
        run_clamav_cli_check(report, disk_path);
    }
    if config.use_circl_hashlookup && !report.sha256.is_empty() {
        run_circl_hash_check(report);
    }
    recompute_report_verdict(report);
}

/// Exact package version query extracted cleanly from repository manifests or lockfiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPackageQuery {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub is_dev: bool,
}

/// Runs configured online dependency checks (OSV.dev) for repository manifests cleanly.
pub fn run_external_repo_checks(
    report: &mut ScanReport,
    packages: &[RepoPackageQuery],
    config: &ScanToolConfig,
) {
    if !config.use_osv_dev {
        return;
    }
    if packages.is_empty() {
        report.tool_checks.push(ToolCheckResult {
            id: "osv_dev".to_string(),
            label: "OSV.dev Vulnerability Database".to_string(),
            description: "Checks dependencies for published security vulnerabilities.".to_string(),
            status: "clean".to_string(),
            summary: "No pinned lockfile/manifest packages required vulnerability lookup.".to_string(),
        });
        return;
    }

    let queries: Vec<serde_json::Value> = packages
        .iter()
        .take(25)
        .map(|pkg| {
            serde_json::json!({
                "version": pkg.version,
                "package": { "ecosystem": pkg.ecosystem, "name": pkg.name }
            })
        })
        .collect();

    let agent: Agent = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(6)))
        .http_status_as_error(false)
        .build()
        .into();

    let payload = serde_json::json!({ "queries": queries });
    let payload_body = serde_json::to_string(&payload).unwrap_or_default();
    match agent
        .post("https://api.osv.dev/v1/querybatch")
        .header("Content-Type", "application/json")
        .send(payload_body.as_bytes())
    {
        Ok(res) if res.status().as_u16() < 400 => {
            let text = res.into_body().read_to_string().unwrap_or_default();
            let parsed = serde_json::from_str::<serde_json::Value>(&text).unwrap_or_default();
            let mut runtime_hits = 0usize;
            let mut dev_hits = 0usize;
            if let Some(results) = parsed["results"].as_array() {
                for (idx, item) in results.iter().enumerate() {
                    if let Some(vulns) = item["vulns"].as_array()
                        && !vulns.is_empty()
                        && let Some(pkg) = packages.get(idx)
                    {
                        let sample_ids: Vec<&str> = vulns
                            .iter()
                            .take(3)
                            .filter_map(|v| v["id"].as_str())
                            .collect();
                        if pkg.is_dev {
                            dev_hits += vulns.len();
                            report.findings.push(Finding {
                                id: format!("OSV_DEV_VULN_{}", pkg.name.to_ascii_uppercase()),
                                severity: Severity::Low,
                                category: "dependency_cve".to_string(),
                                title: format!(
                                    "Dev-tool dependency advisory `{}` ({})",
                                    pkg.name, pkg.version
                                ),
                                detail: format!(
                                    "Build/test-only devDependency matched {} upstream advisory ID(s): {} (not shipped in compiled runtime apps).",
                                    vulns.len(),
                                    sample_ids.join(", ")
                                ),
                                path: report.target_name.clone(),
                            });
                        } else {
                            runtime_hits += vulns.len();
                            report.findings.push(Finding {
                                id: format!("OSV_VULN_{}", pkg.name.to_ascii_uppercase()),
                                severity: Severity::Medium,
                                category: "dependency_cve".to_string(),
                                title: format!(
                                    "Vulnerable runtime dependency `{}` ({})",
                                    pkg.name, pkg.version
                                ),
                                detail: format!(
                                    "OSV.dev listed {} known vulnerability ID(s): {}",
                                    vulns.len(),
                                    sample_ids.join(", ")
                                ),
                                path: report.target_name.clone(),
                            });
                        }
                    }
                }
            }
            report.tool_checks.push(ToolCheckResult {
                id: "osv_dev".to_string(),
                label: "OSV.dev Vulnerability Database".to_string(),
                description: "Checked open-source libraries against known vulnerabilities.".to_string(),
                status: if runtime_hits > 0 {
                    "warning"
                } else {
                    "clean"
                }
                .to_string(),
                summary: if runtime_hits > 0 {
                    format!(
                        "Found {runtime_hits} runtime dependency vulnerability match(es) across {} locked packages.",
                        queries.len()
                    )
                } else if dev_hits > 0 {
                    format!(
                        "0 runtime dependency CVEs across {} checked packages ({dev_hits} dev-tool advisory noted).",
                        queries.len()
                    )
                } else {
                    format!("0 known CVEs across {} checked packages.", queries.len())
                },
            });
            recompute_report_verdict(report);
        }
        Ok(res) => {
            report.tool_checks.push(ToolCheckResult {
                id: "osv_dev".to_string(),
                label: "OSV.dev Vulnerability Database".to_string(),
                description: "Checked open-source libraries against known vulnerabilities.".to_string(),
                status: "unavailable".to_string(),
                summary: format!("OSV.dev returned HTTP {}.", res.status().as_u16()),
            });
        }
        Err(err) => {
            report.tool_checks.push(ToolCheckResult {
                id: "osv_dev".to_string(),
                label: "OSV.dev Vulnerability Database".to_string(),
                description: "Checked open-source libraries against known vulnerabilities.".to_string(),
                status: "unavailable".to_string(),
                summary: format!("Could not reach OSV.dev offline/online check: {err}"),
            });
        }
    }
}

fn run_authenticode_check(report: &mut ScanReport, disk_path: &Path) {
    #[cfg(target_os = "windows")]
    {
        let ext = disk_path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !matches!(ext.as_str(), "exe" | "dll" | "msi" | "sys" | "ps1" | "cab" | "cat") {
            return;
        }
        let escaped = disk_path.display().to_string().replace('\'', "''");
        let ps = format!(
            "$s = Get-AuthenticodeSignature -LiteralPath '{escaped}' -ErrorAction SilentlyContinue; if ($s) {{ $subj = if ($s.SignerCertificate) {{ [string]$s.SignerCertificate.Subject }} else {{ '' }}; [pscustomobject]@{{ status = [string]$s.Status; subject = $subj }} | ConvertTo-Json -Compress }}"
        );
        let mut cmd = Command::new("powershell");
        cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps]);
        cmd.creation_flags(CREATE_NO_WINDOW);
        let Ok(out) = cmd.output() else {
            return;
        };
        if !out.status.success() {
            return;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(text.trim()) {
            let status = json["status"].as_str().unwrap_or("Unknown");
            let subject = json["subject"].as_str().unwrap_or("");
            if status == "Valid" {
                report.tool_checks.push(ToolCheckResult {
                    id: "authenticode".to_string(),
                    label: "Digital Publisher Verification".to_string(),
                    description: "Checks if Windows trusts the app publisher's digital signature.".to_string(),
                    status: "clean".to_string(),
                    summary: if subject.is_empty() {
                        "Verified publisher certificate is valid.".to_string()
                    } else {
                        format!("Valid digital signature from: {subject}")
                    },
                });
            } else if matches!(status, "HashMismatch" | "NotTrusted") {
                report.findings.push(Finding {
                    id: "AUTHENTICODE_INVALID".to_string(),
                    severity: Severity::High,
                    category: "signature".to_string(),
                    title: format!("Digital signature failed verification ({status})"),
                    detail: "The app's publisher certificate was altered or explicitly untrusted by Windows.".to_string(),
                    path: report.target_name.clone(),
                });
                report.tool_checks.push(ToolCheckResult {
                    id: "authenticode".to_string(),
                    label: "Digital Publisher Verification".to_string(),
                    description: "Checks if Windows trusts the app publisher's digital signature.".to_string(),
                    status: "flagged".to_string(),
                    summary: format!("Signature status: {status}"),
                });
            } else {
                report.tool_checks.push(ToolCheckResult {
                    id: "authenticode".to_string(),
                    label: "Digital Publisher Verification".to_string(),
                    description: "Checks if Windows trusts the app publisher's digital signature.".to_string(),
                    status: "warning".to_string(),
                    summary: "No trusted publisher certificate attached (unsigned app).".to_string(),
                });
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (report, disk_path);
    }
}

fn run_defender_cli_check(report: &mut ScanReport, disk_path: &Path) {
    let Some(mpcmd) = find_windows_defender_cli() else {
        report.tool_checks.push(ToolCheckResult {
            id: "defender_cli".to_string(),
            label: "Microsoft Defender Second Opinion".to_string(),
            description: "Runs Microsoft Defender on the file quietly without executing it.".to_string(),
            status: "unavailable".to_string(),
            summary: "Microsoft Defender CLI not available on this OS.".to_string(),
        });
        return;
    };

    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new(&mpcmd);
        cmd.args(["-Scan", "-ScanType", "3", "-File"]);
        cmd.arg(disk_path);
        cmd.arg("-DisableRemediation");
        cmd.creation_flags(CREATE_NO_WINDOW);
        match cmd.output() {
            Ok(out) => {
                let code = out.status.code().unwrap_or(1);
                let stdout = String::from_utf8_lossy(&out.stdout);
                if code == 0 {
                    report.tool_checks.push(ToolCheckResult {
                        id: "defender_cli".to_string(),
                        label: "Microsoft Defender Second Opinion".to_string(),
                        description: "Checked using Microsoft Defender signatures.".to_string(),
                        status: "clean".to_string(),
                        summary: "Microsoft Defender found 0 threats.".to_string(),
                    });
                } else if code == 2 {
                    report.findings.push(Finding {
                        id: "DEFENDER_THREAT_FOUND".to_string(),
                        severity: Severity::Malicious,
                        category: "external_av".to_string(),
                        title: "Microsoft Defender detected a threat".to_string(),
                        detail: stdout.lines().take(4).collect::<Vec<_>>().join(" "),
                        path: report.target_name.clone(),
                    });
                    report.tool_checks.push(ToolCheckResult {
                        id: "defender_cli".to_string(),
                        label: "Microsoft Defender Second Opinion".to_string(),
                        description: "Checked using Microsoft Defender signatures.".to_string(),
                        status: "flagged".to_string(),
                        summary: "Microsoft Defender flagged this file as harmful.".to_string(),
                    });
                } else {
                    report.tool_checks.push(ToolCheckResult {
                        id: "defender_cli".to_string(),
                        label: "Microsoft Defender Second Opinion".to_string(),
                        description: "Checked using Microsoft Defender signatures.".to_string(),
                        status: "warning".to_string(),
                        summary: format!("Defender finished with status code {code}."),
                    });
                }
            }
            Err(err) => {
                report.tool_checks.push(ToolCheckResult {
                    id: "defender_cli".to_string(),
                    label: "Microsoft Defender Second Opinion".to_string(),
                    description: "Checked using Microsoft Defender signatures.".to_string(),
                    status: "unavailable".to_string(),
                    summary: format!("Could not invoke Defender: {err}"),
                });
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (mpcmd, disk_path);
    }
}

fn run_clamav_cli_check(report: &mut ScanReport, disk_path: &Path) {
    let Some(bin) = find_clamav_cli() else {
        report.tool_checks.push(ToolCheckResult {
            id: "clamav_cli".to_string(),
            label: "ClamAV Antivirus Engine".to_string(),
            description: "Checks against ClamAV malware database if installed.".to_string(),
            status: "unavailable".to_string(),
            summary: "ClamAV is not installed on this device (optional).".to_string(),
        });
        return;
    };

    let mut cmd = Command::new(&bin);
    cmd.arg("--no-summary").arg(disk_path);
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    match cmd.output() {
        Ok(out) => {
            let code = out.status.code().unwrap_or(2);
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if code == 0 {
                report.tool_checks.push(ToolCheckResult {
                    id: "clamav_cli".to_string(),
                    label: "ClamAV Antivirus Engine".to_string(),
                    description: "Checked with local ClamAV malware database.".to_string(),
                    status: "clean".to_string(),
                    summary: format!("ClamAV ({bin}) found 0 threats."),
                });
            } else if code == 1 {
                report.findings.push(Finding {
                    id: "CLAMAV_SIGNATURE_MATCH".to_string(),
                    severity: Severity::Malicious,
                    category: "external_av".to_string(),
                    title: "ClamAV signature match detected".to_string(),
                    detail: stdout,
                    path: report.target_name.clone(),
                });
                report.tool_checks.push(ToolCheckResult {
                    id: "clamav_cli".to_string(),
                    label: "ClamAV Antivirus Engine".to_string(),
                    description: "Checked with local ClamAV malware database.".to_string(),
                    status: "flagged".to_string(),
                    summary: "ClamAV matched a malware signature.".to_string(),
                });
            } else {
                report.tool_checks.push(ToolCheckResult {
                    id: "clamav_cli".to_string(),
                    label: "ClamAV Antivirus Engine".to_string(),
                    description: "Checks against ClamAV malware database.".to_string(),
                    status: "warning".to_string(),
                    summary: format!("ClamAV exited with code {code}."),
                });
            }
        }
        Err(err) => {
            report.tool_checks.push(ToolCheckResult {
                id: "clamav_cli".to_string(),
                label: "ClamAV Antivirus Engine".to_string(),
                description: "Checks against ClamAV malware database.".to_string(),
                status: "unavailable".to_string(),
                summary: format!("Failed launching {bin}: {err}"),
            });
        }
    }
}

fn run_circl_hash_check(report: &mut ScanReport) {
    let clean_hash = report.sha256.trim().to_ascii_lowercase();
    if clean_hash.len() != 64 {
        return;
    }
    let endpoint = format!("https://hashlookup.circl.lu/lookup/sha256/{clean_hash}");
    let agent: Agent = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(3)))
        .http_status_as_error(false)
        .build()
        .into();

    match agent.get(&endpoint).header("Accept", "application/json").call() {
        Ok(res) if res.status().as_u16() == 200 => {
            let text = res.into_body().read_to_string().unwrap_or_default();
            let parsed = serde_json::from_str::<serde_json::Value>(&text).unwrap_or_default();
            let pkg_name = parsed["ProductCode"]["ProductName"]
                .as_str()
                .or_else(|| parsed["FileName"].as_str())
                .unwrap_or("Official registered software release");
            report.tool_checks.push(ToolCheckResult {
                id: "circl_hashlookup".to_string(),
                label: "CIRCL Known-Software Lookup".to_string(),
                description: "Matches exact file fingerprints against known official OS/app releases.".to_string(),
                status: "clean".to_string(),
                summary: format!("Matched known official file record: {pkg_name}"),
            });
        }
        Ok(res) if res.status().as_u16() == 404 => {
            report.tool_checks.push(ToolCheckResult {
                id: "circl_hashlookup".to_string(),
                label: "CIRCL Known-Software Lookup".to_string(),
                description: "Matches exact file fingerprints against known official OS/app releases.".to_string(),
                status: "clean".to_string(),
                summary: "No entry in public NSRL/CIRCL catalog (normal for newer or custom builds).".to_string(),
            });
        }
        Ok(res) => {
            report.tool_checks.push(ToolCheckResult {
                id: "circl_hashlookup".to_string(),
                label: "CIRCL Known-Software Lookup".to_string(),
                description: "Matches exact file fingerprints against known official OS/app releases.".to_string(),
                status: "unavailable".to_string(),
                summary: format!("Lookup service returned HTTP {}.", res.status().as_u16()),
            });
        }
        Err(err) => {
            report.tool_checks.push(ToolCheckResult {
                id: "circl_hashlookup".to_string(),
                label: "CIRCL Known-Software Lookup".to_string(),
                description: "Matches exact file fingerprints against known official OS/app releases.".to_string(),
                status: "unavailable".to_string(),
                summary: format!("Offline or network timeout: {err}"),
            });
        }
    }
}
