use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use crate::{ProcessEntry, StartupEntry};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Filters running processes that hold elevated/root privileges.
pub fn elevated_processes(processes: &[ProcessEntry]) -> Vec<ProcessEntry> {
    processes.iter().filter(|p| p.is_elevated).cloned().collect()
}

/// Enumerates automatic startup locations without modifying OS protections.
pub fn list_startup_entries() -> Vec<StartupEntry> {
    #[cfg(target_os = "windows")]
    {
        let mut entries = Vec::new();
        for key in [
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        ] {
            let mut cmd = Command::new("reg");
            cmd.args(["query", key]);
            cmd.creation_flags(CREATE_NO_WINDOW);
            if let Ok(out) = cmd.output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with("HKEY_") {
                        continue;
                    }
                    entries.push(StartupEntry {
                        name: trimmed.split_whitespace().next().unwrap_or("entry").to_string(),
                        source: key.to_string(),
                        command: trimmed.to_string(),
                        runs_elevated: key.starts_with("HKLM"),
                    });
                }
            }
        }
        entries
    }

    #[cfg(target_os = "linux")]
    {
        let mut entries = Vec::new();
        for dir in ["/etc/xdg/autostart", "/etc/systemd/system"] {
            if let Ok(read) = std::fs::read_dir(dir) {
                for item in read.flatten() {
                    entries.push(StartupEntry {
                        name: item.file_name().to_string_lossy().into_owned(),
                        source: dir.to_string(),
                        command: item.path().to_string_lossy().into_owned(),
                        runs_elevated: dir.starts_with("/etc/systemd"),
                    });
                }
            }
        }
        entries
    }

    #[cfg(target_os = "macos")]
    {
        let mut entries = Vec::new();
        for dir in ["/Library/LaunchDaemons", "/Library/LaunchAgents"] {
            if let Ok(read) = std::fs::read_dir(dir) {
                for item in read.flatten() {
                    entries.push(StartupEntry {
                        name: item.file_name().to_string_lossy().into_owned(),
                        source: dir.to_string(),
                        command: item.path().to_string_lossy().into_owned(),
                        runs_elevated: dir.contains("LaunchDaemons"),
                    });
                }
            }
        }
        entries
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Explains honest remediation options when attempting to drop rights of a running process.
pub fn running_elevation_remediation(pid: u32) -> String {
    format!(
        "Operating system kernels lock a process security token after launch, so elevation cannot be stripped from PID {pid} in place. Choose Freeze, Terminate, or Restart unelevated."
    )
}
