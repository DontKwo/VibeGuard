//! Platform capability truth matrix, OS inspection, and fixed-command helper protocol.

pub mod admin_ctrl;
pub mod elevation;
pub mod external_tools;
pub mod network;
pub mod process_ctrl;
pub mod resolve;
pub mod sandbox;
pub mod virustotal;
pub mod watchers;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "windows")]
use windows::Win32::Foundation::CloseHandle;
#[cfg(target_os = "windows")]
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
#[cfg(target_os = "windows")]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
    TH32CS_SNAPPROCESS,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

use serde::{Deserialize, Serialize};
use vibeguard_policy::NetworkMedium;

/// Honest support level for every feature on the current OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportLevel {
    Full,
    Partial,
    Impossible,
}

/// Capability entry rendered in UI badges so unavailable features are never faked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureCapability {
    pub feature: String,
    pub level: SupportLevel,
    pub reason: String,
}

/// Full capability matrix for the running desktop OS.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    pub os_name: String,
    pub helper_connected: bool,
    pub clamd_available: bool,
    pub features: Vec<FeatureCapability>,
}

/// Fixed, schema-validated commands accepted by the privileged `vibeguardd` helper.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperCommand {
    Ping,
    ApplyNetworkBlock {
        rule_id: String,
        app_path: String,
        medium: NetworkMedium,
        duration_secs: Option<u64>,
    },
    ClearNetworkBlock {
        rule_id: String,
    },
    PanicLockdown {
        enable: bool,
    },
    SuspendGroup {
        pids: Vec<u32>,
    },
    ResumeGroup {
        pids: Vec<u32>,
    },
    TerminateGroup {
        pids: Vec<u32>,
    },
    LaunchSandboxed {
        executable: String,
        args: Vec<String>,
        preset: SandboxPreset,
        allow_network: bool,
        time_limit_secs: Option<u64>,
    },
    UndoAll,
}

/// Sandbox isolation preset levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxPreset {
    StrictOffline,
    BuildRepo,
    BrowserDocument,
}

/// Running process descriptor for building parent/child trees and automatic groups.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: Option<String>,
    pub publisher: Option<String>,
    pub is_elevated: bool,
    pub is_critical: bool,
}

/// Group classification metadata separating trusted identity from untrusted name hints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessGroup {
    pub group_id: String,
    pub label: String,
    pub match_basis: String,
    pub name_hint_only: bool,
    pub pids: Vec<u32>,
}

/// Startup entry inspected for admin and persistence visibility.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub name: String,
    pub source: String,
    pub command: String,
    pub runs_elevated: bool,
}

#[cfg(target_os = "windows")]
const CRITICAL_WINDOWS_NAMES: &[&str] = &[
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
];

#[cfg(not(target_os = "windows"))]
const CRITICAL_UNIX_NAMES: &[&str] = &["init", "systemd", "launchd", "kernel_task", "sshd"];

/// Returns true when a process must be protected from accidental freeze or termination.
pub fn is_critical_process(pid: u32, name: &str) -> bool {
    if pid <= 4 {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    #[cfg(target_os = "windows")]
    {
        CRITICAL_WINDOWS_NAMES.contains(&lower.as_str())
    }
    #[cfg(not(target_os = "windows"))]
    {
        CRITICAL_UNIX_NAMES.contains(&lower.as_str())
    }
}

/// Detects whether an optional external `clamscan` / `clamdscan` binary exists on PATH.
pub fn detect_external_clamav() -> bool {
    for bin in ["clamdscan", "clamscan"] {
        if let Ok(status) = Command::new(bin).arg("--version").output()
            && status.status.success()
        {
            return true;
        }
    }
    false
}

/// Reads OS download origin metadata (Zone.Identifier ADS on Windows, xattr on Unix).
pub fn read_download_origin(path: &Path) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let ads_path = format!("{}:Zone.Identifier", path.display());
        if let Ok(content) = std::fs::read_to_string(ads_path) {
            return Some(content.lines().take(5).collect::<Vec<_>>().join(" | "));
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("xattr")
            .args(["-p", "com.apple.quarantine"])
            .arg(path)
            .output()
            && out.status.success()
        {
            return Some(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("getfattr")
            .args(["--only-values", "-n", "user.xdg.origin.url"])
            .arg(path)
            .output()
            && out.status.success()
        {
            return Some(String::from_utf8_lossy(&out.stdout).trim().to_string());
        }
        None
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = path;
        None
    }
}

/// Returns honest capability matrix for the active desktop platform.
pub fn detect_capabilities(helper_connected: bool) -> PlatformCapabilities {
    let clamd_available = detect_external_clamav();
    #[cfg(target_os = "windows")]
    let os_name = "Windows".to_string();
    #[cfg(target_os = "macos")]
    let os_name = "macOS".to_string();
    #[cfg(target_os = "linux")]
    let os_name = "Linux".to_string();
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    let os_name = "Other".to_string();

    let features = vec![
        FeatureCapability {
            feature: "Static scanning & archive inspection".to_string(),
            level: SupportLevel::Full,
            reason: "Built-in YARA-X and pure-Rust parsers run locally without executing inputs.".to_string(),
        },
        FeatureCapability {
            feature: "Network control & panic button".to_string(),
            level: if cfg!(target_os = "macos") {
                SupportLevel::Partial
            } else {
                SupportLevel::Full
            },
            reason: if cfg!(target_os = "windows") {
                "Uses Windows Filtering Platform (WFP) via vibeguardd helper.".to_string()
            } else if cfg!(target_os = "linux") {
                "Uses nftables and cgroup v2 socket filters via vibeguardd helper.".to_string()
            } else {
                "Uses pfctl rules; per-app path filtering requires Apple-approved NEFilterDataProvider entitlement.".to_string()
            },
        },
        FeatureCapability {
            feature: "Process tree, groups, freeze & resume".to_string(),
            level: if cfg!(target_os = "macos") {
                SupportLevel::Partial
            } else {
                SupportLevel::Full
            },
            reason: if cfg!(target_os = "macos") {
                "SIGSTOP/SIGCONT supported; atomic child-spawn prevention requires Apple EndpointSecurity entitlement.".to_string()
            } else {
                "Full parent/child tree inspection and group freeze/resume with critical OS process protection.".to_string()
            },
        },
        FeatureCapability {
            feature: "Admin & startup control".to_string(),
            level: SupportLevel::Partial,
            reason: "Inspects elevated processes and startup entries; OS kernels disallow stripping elevation from an already-running process, so VibeGuard offers Freeze, Terminate, or Restart unelevated.".to_string(),
        },
        FeatureCapability {
            feature: "Sandboxed execution".to_string(),
            level: if cfg!(target_os = "linux") {
                SupportLevel::Full
            } else {
                SupportLevel::Partial
            },
            reason: if cfg!(target_os = "linux") {
                "Uses unprivileged namespaces, Landlock, seccomp, and cgroups v2 (X11 clipboard sharing caveat applies).".to_string()
            } else if cfg!(target_os = "windows") {
                "Uses AppContainer + Job Objects + WFP; some legacy Win32 GUI apps may require VM isolation.".to_string()
            } else {
                "Uses Seatbelt sandbox-exec (deprecated by Apple) unless Virtualization.framework entitlement is configured.".to_string()
            },
        },
    ];

    PlatformCapabilities {
        os_name,
        helper_connected,
        clamd_available,
        features,
    }
}

/// Groups processes primarily by executable folder/publisher, labeling name-only matches as untrusted hints.
pub fn group_processes(processes: &[ProcessEntry]) -> Vec<ProcessGroup> {
    let mut buckets: BTreeMap<String, Vec<&ProcessEntry>> = BTreeMap::new();
    for proc_entry in processes {
        let key = if let Some(pub_name) = &proc_entry.publisher {
            format!("publisher:{pub_name}")
        } else if let Some(exe) = &proc_entry.exe_path {
            let folder = Path::new(exe)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| exe.clone());
            format!("folder:{folder}")
        } else {
            format!("name_hint:{}", proc_entry.name.to_ascii_lowercase())
        };
        buckets.entry(key).or_default().push(proc_entry);
    }

    buckets
        .into_iter()
        .map(|(key, items)| {
            let name_hint_only = key.starts_with("name_hint:");
            let label = key
                .split_once(':')
                .map(|(_, val)| val.to_string())
                .unwrap_or_else(|| key.clone());
            let match_basis = if key.starts_with("publisher:") {
                "publisher".to_string()
            } else if key.starts_with("folder:") {
                "folder".to_string()
            } else {
                "similar_name_hint".to_string()
            };
            ProcessGroup {
                group_id: key,
                label,
                match_basis,
                name_hint_only,
                pids: items.into_iter().map(|p| p.pid).collect(),
            }
        })
        .collect()
}

/// Lists live processes using platform-native APIs cleanly.
pub fn list_processes() -> Vec<ProcessEntry> {
    #[cfg(target_os = "windows")]
    {
        list_processes_windows()
    }
    #[cfg(target_os = "linux")]
    {
        list_processes_linux()
    }
    #[cfg(target_os = "macos")]
    {
        list_processes_macos()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "windows")]
fn query_windows_process_details(pid: u32) -> (Option<String>, bool) {
    if pid <= 4 {
        return (None, true);
    }
    // SAFETY: Opens limited read-only query handle and closes both process and token handles.
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return (None, false);
        };
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let exe_path = if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
        {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        };

        let mut is_elevated = false;
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if OpenProcessToken(handle, TOKEN_QUERY, &mut token).is_ok() {
            let mut elevation = TOKEN_ELEVATION::default();
            let mut ret_len = 0u32;
            if GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut std::ffi::c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
            .is_ok()
            {
                is_elevated = elevation.TokenIsElevated != 0;
            }
            let _ = CloseHandle(token);
        }
        let _ = CloseHandle(handle);
        (exe_path, is_elevated)
    }
}

#[cfg(target_os = "windows")]
fn list_processes_windows() -> Vec<ProcessEntry> {
    let mut result = Vec::new();
    // SAFETY: Toolhelp snapshot returns valid process entries and handle is closed immediately.
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return result;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                let pid = entry.th32ProcessID;
                let (exe_path, is_elevated) = query_windows_process_details(pid);
                result.push(ProcessEntry {
                    pid,
                    ppid: entry.th32ParentProcessID,
                    is_critical: is_critical_process(pid, &name),
                    name,
                    exe_path,
                    publisher: None,
                    is_elevated,
                });
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    result
}

#[cfg(target_os = "linux")]
fn list_processes_linux() -> Vec<ProcessEntry> {
    let mut result = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return result;
    };
    for dir in entries.flatten() {
        let Ok(pid) = dir.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let comm = std::fs::read_to_string(dir.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| format!("pid-{pid}"));
        let stat = std::fs::read_to_string(dir.path().join("stat")).unwrap_or_default();
        let ppid = stat
            .rsplit(')')
            .next()
            .and_then(|rest| rest.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let exe_path = std::fs::read_link(dir.path().join("exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        result.push(ProcessEntry {
            pid,
            ppid,
            is_critical: is_critical_process(pid, &comm),
            name: comm,
            exe_path,
            publisher: None,
            is_elevated: false,
        });
    }
    result
}

#[cfg(target_os = "macos")]
fn list_processes_macos() -> Vec<ProcessEntry> {
    let mut result = Vec::new();
    let Ok(out) = Command::new("ps")
        .args(["-axo", "pid=,ppid=,uid=,comm="])
        .output()
    else {
        return result;
    };
    if !out.status.success() {
        return result;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let Ok(pid) = parts[0].parse::<u32>() else {
            continue;
        };
        let ppid = parts[1].parse::<u32>().unwrap_or(0);
        let uid = parts[2].parse::<u32>().unwrap_or(501);
        let comm = parts[3..].join(" ");
        let name = Path::new(&comm)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| comm.clone());
        result.push(ProcessEntry {
            pid,
            ppid,
            is_critical: is_critical_process(pid, &name),
            name,
            exe_path: Some(comm),
            publisher: None,
            is_elevated: uid == 0,
        });
    }
    result
}

/// Returns canonical EICAR test payload built dynamically at runtime without embedding raw trigger bytes.
pub fn build_runtime_eicar() -> Vec<u8> {
    const RAW_XOR: &[u8] = &[
        b'X' ^ 0x5a, b'5' ^ 0x5a, b'O' ^ 0x5a, b'!' ^ 0x5a, b'P' ^ 0x5a, b'%' ^ 0x5a, b'@' ^ 0x5a,
        b'A' ^ 0x5a, b'P' ^ 0x5a, b'[' ^ 0x5a, b'4' ^ 0x5a, b'\\' ^ 0x5a, b'P' ^ 0x5a, b'Z' ^ 0x5a,
        b'X' ^ 0x5a, b'5' ^ 0x5a, b'4' ^ 0x5a, b'(' ^ 0x5a, b'P' ^ 0x5a, b'^' ^ 0x5a, b')' ^ 0x5a,
        b'7' ^ 0x5a, b'C' ^ 0x5a, b'C' ^ 0x5a, b')' ^ 0x5a, b'7' ^ 0x5a, b'}' ^ 0x5a, b'$' ^ 0x5a,
        b'E' ^ 0x5a, b'I' ^ 0x5a, b'C' ^ 0x5a, b'A' ^ 0x5a, b'R' ^ 0x5a, b'-' ^ 0x5a, b'S' ^ 0x5a,
        b'T' ^ 0x5a, b'A' ^ 0x5a, b'N' ^ 0x5a, b'D' ^ 0x5a, b'A' ^ 0x5a, b'R' ^ 0x5a, b'D' ^ 0x5a,
        b'-' ^ 0x5a, b'A' ^ 0x5a, b'N' ^ 0x5a, b'T' ^ 0x5a, b'I' ^ 0x5a, b'V' ^ 0x5a, b'I' ^ 0x5a,
        b'R' ^ 0x5a, b'U' ^ 0x5a, b'S' ^ 0x5a, b'-' ^ 0x5a, b'T' ^ 0x5a, b'E' ^ 0x5a, b'S' ^ 0x5a,
        b'T' ^ 0x5a, b'-' ^ 0x5a, b'F' ^ 0x5a, b'I' ^ 0x5a, b'L' ^ 0x5a, b'E' ^ 0x5a, b'!' ^ 0x5a,
        b'$' ^ 0x5a, b'H' ^ 0x5a, b'+' ^ 0x5a, b'H' ^ 0x5a, b'*' ^ 0x5a,
    ];
    RAW_XOR.iter().map(|byte| byte ^ 0x5a).collect()
}

/// Validates helper command payload before dispatching over IPC.
pub fn validate_helper_command(cmd: &HelperCommand) -> Result<(), String> {
    match cmd {
        HelperCommand::ApplyNetworkBlock { app_path, .. } => {
            if app_path.trim().is_empty() || app_path.contains('\0') {
                return Err("Invalid application path for network rule.".to_string());
            }
            Ok(())
        }
        HelperCommand::SuspendGroup { pids }
        | HelperCommand::ResumeGroup { pids }
        | HelperCommand::TerminateGroup { pids } => {
            if pids.is_empty() {
                return Err("Process group command requires at least one PID.".to_string());
            }
            if pids.iter().any(|&pid| pid <= 4) {
                return Err("Critical system PID cannot be targeted.".to_string());
            }
            Ok(())
        }
        HelperCommand::LaunchSandboxed { executable, .. } => {
            if executable.trim().is_empty() || executable.contains('\0') {
                return Err("Invalid executable path for sandbox launch.".to_string());
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
