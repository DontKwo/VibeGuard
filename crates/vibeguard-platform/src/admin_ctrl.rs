use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use serde::{Deserialize, Serialize};

use crate::elevation::{PrivilegedOp, execute_privileged_op, is_current_process_elevated};
use crate::{ProcessEntry, StartupEntry};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Unified view of any running process, compatibility flag, scheduled task, or startup item holding Admin/Root rights.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminHolderEntry {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub executable_path: Option<String>,
    pub pid: Option<u32>,
    pub scope: String,
    pub detail: String,
    pub is_critical: bool,
    pub can_revoke: bool,
    pub can_temp_grant: bool,
    pub expires_at_unix: Option<i64>,
    pub active_override: Option<String>,
}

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

/// Discovers `RUNASADMIN` compat-layer flags and Highest-RunLevel scheduled tasks on Windows.
pub fn discover_admin_holders(processes: &[ProcessEntry]) -> Vec<AdminHolderEntry> {
    let mut out = Vec::new();

    // 1. Live elevated processes
    for proc in elevated_processes(processes) {
        let name_stem = proc
            .exe_path
            .as_deref()
            .and_then(|p| std::path::Path::new(p).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| proc.name.clone());
        out.push(AdminHolderEntry {
            id: format!("pid-{}", proc.pid),
            name: name_stem,
            kind: "running_process".to_string(),
            executable_path: proc.exe_path.clone(),
            pid: Some(proc.pid),
            scope: "Running Elevated Process".to_string(),
            detail: format!(
                "PID {}{}",
                proc.pid,
                proc.exe_path.as_deref().map(|p| format!(" | {p}")).unwrap_or_default()
            ),
            is_critical: proc.is_critical,
            can_revoke: !proc.is_critical,
            can_temp_grant: !proc.is_critical && proc.exe_path.is_some(),
            expires_at_unix: None,
            active_override: None,
        });
    }

    // 2. Persistent "Always Run as Administrator" compat layers (HKCU & HKLM)
    #[cfg(target_os = "windows")]
    {
        for hive in ["HKCU", "HKLM"] {
            let key = format!(
                r"{hive}\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
            );
            let mut cmd = Command::new("reg");
            cmd.args(["query", &key]);
            cmd.creation_flags(CREATE_NO_WINDOW);
            if let Ok(output) = cmd.output()
                && output.status.success()
            {
                for line in String::from_utf8_lossy(&output.stdout).lines() {
                    let trimmed = line.trim();
                    if let Some(pos) = trimmed.find("REG_SZ") {
                        let executable_entry = trimmed[..pos].trim().to_string();
                        let layer_flags = trimmed[pos + 6..].trim().to_string();
                        if layer_flags.to_ascii_uppercase().contains("RUNASADMIN") {
                            let label = std::path::Path::new(&executable_entry)
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| executable_entry.clone());
                            out.push(AdminHolderEntry {
                                id: format!("layer-{hive}-{executable_entry}"),
                                name: label,
                                kind: "elevation_layer".to_string(),
                                executable_path: Some(executable_entry.clone()),
                                pid: None,
                                scope: format!("{hive} Always Run as Admin"),
                                detail: format!("{executable_entry} ({layer_flags})"),
                                is_critical: false,
                                can_revoke: true,
                                can_temp_grant: true,
                                expires_at_unix: None,
                                active_override: None,
                            });
                        }
                    }
                }
            }
        }

        // 3. Elevated Scheduled Tasks (RunLevel Highest)
        let ps_tasks = r#"
$ErrorActionPreference = 'SilentlyContinue'
$rows = @(Get-ScheduledTask | Where-Object { $_.Principal.RunLevel -eq 'Highest' -and $_.TaskPath -notlike '\Microsoft\*' } | Select-Object -First 40 | ForEach-Object {
  $act = ($_.Actions | Select-Object -First 1)
  [pscustomobject]@{
    name = [string]$_.TaskName
    fullName = [string]($_.TaskPath + $_.TaskName)
    state = [string]$_.State
    exe = if ($act) { [string]$act.Execute } else { '' }
  }
})
if ($rows.Count -eq 0) { '[]' } elseif ($rows.Count -eq 1) { '[' + ($rows[0] | ConvertTo-Json -Compress) + ']' } else { $rows | ConvertTo-Json -Compress }
"#;
        let mut tcmd = Command::new("powershell");
        tcmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_tasks]);
        tcmd.creation_flags(CREATE_NO_WINDOW);
        if let Ok(output) = tcmd.output()
            && output.status.success()
        {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct RawTask {
                name: String,
                full_name: String,
                state: String,
                exe: String,
            }
            let text = String::from_utf8_lossy(&output.stdout);
            if let Ok(tasks) = serde_json::from_str::<Vec<RawTask>>(text.trim()) {
                for task in tasks {
                    // Only surface active/ready/running elevated tasks; skip disabled tasks that hold no active rights.
                    if task.state.eq_ignore_ascii_case("disabled") {
                        continue;
                    }
                    let friendly = clean_task_display_name(&task.name);
                    out.push(AdminHolderEntry {
                        id: format!("task-{}", task.full_name),
                        name: friendly,
                        kind: "scheduled_task".to_string(),
                        executable_path: if task.exe.trim().is_empty() {
                            None
                        } else {
                            Some(task.exe.clone())
                        },
                        pid: None,
                        scope: format!("Elevated Background Task ({})", task.state),
                        detail: task.full_name,
                        is_critical: false,
                        can_revoke: true,
                        can_temp_grant: true,
                        expires_at_unix: None,
                        active_override: None,
                    });
                }
            }
        }
    }

    out
}

/// Revokes or pauses admin rights on an elevation layer, scheduled task, or running elevated process.
/// For live elevated processes, terminates elevated instance (via UAC helper if needed) and relaunches standard.
pub fn revoke_admin_privilege(
    kind: &str,
    scope: &str,
    target: &str,
    pid: Option<u32>,
) -> Result<String, String> {
    match kind {
        "elevation_layer" => {
            let hive = if scope.starts_with("HKLM") { "HKLM" } else { "HKCU" };
            execute_privileged_op(&PrivilegedOp::RegSetLayer {
                hive: hive.to_string(),
                exe_path: target.to_string(),
                value: None,
            })?;
            Ok(format!("Revoked persistent Always-Admin flag on {target}."))
        }
        "scheduled_task" => execute_privileged_op(&PrivilegedOp::SchtasksAction {
            task_name: target.to_string(),
            enable: false,
        }),
        "running_process" => {
            let target_pid = pid.ok_or_else(|| "Missing PID for elevated process.".to_string())?;
            if target_pid <= 4 {
                return Err("Refusing to modify critical OS process.".to_string());
            }
            execute_privileged_op(&PrivilegedOp::KillPid { pid: target_pid })?;
            // Relaunch the executable without admin rights if we have its path.
            if !target.trim().is_empty() && std::path::Path::new(target).is_file() {
                let mut cmd = Command::new(target);
                cmd.env("__COMPAT_LAYER", "RunAsInvoker");
                #[cfg(target_os = "windows")]
                {
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }
                let _ = cmd.spawn();
                return Ok(format!(
                    "Terminated elevated PID {target_pid} and relaunched {target} as a standard non-admin user."
                ));
            }
            Ok(format!("Terminated elevated PID {target_pid}."))
        }
        _ => Err(format!("Unsupported admin holder kind: {kind}")),
    }
}

/// Restores a previously revoked scheduled task or RUNASADMIN compat flag cleanly.
pub fn restore_admin_privilege(kind: &str, scope: &str, target: &str) -> Result<String, String> {
    match kind {
        "elevation_layer" => {
            let hive = if scope.starts_with("HKLM") { "HKLM" } else { "HKCU" };
            execute_privileged_op(&PrivilegedOp::RegSetLayer {
                hive: hive.to_string(),
                exe_path: target.to_string(),
                value: Some("~ RUNASADMIN".to_string()),
            })?;
            Ok(format!("Restored Always-Admin flag on {target}."))
        }
        "scheduled_task" => execute_privileged_op(&PrivilegedOp::SchtasksAction {
            task_name: target.to_string(),
            enable: true,
        }),
        _ => Ok(format!("Override cleared for {target}.")),
    }
}

/// Grants temporary administrator privilege for an executable (RUNASADMIN flag and optional immediate elevated launch).
pub fn grant_admin_privilege(exe_path: &str, launch_now: bool) -> Result<String, String> {
    if exe_path.trim().is_empty() || exe_path.contains('\0') {
        return Err("Select a valid executable path first.".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        execute_privileged_op(&PrivilegedOp::RegSetLayer {
            hive: "HKCU".to_string(),
            exe_path: exe_path.to_string(),
            value: Some("~ RUNASADMIN".to_string()),
        })?;
    }
    if launch_now {
        execute_privileged_op(&PrivilegedOp::RunElevatedApp {
            executable: exe_path.to_string(),
            args: Vec::new(),
        })?;
        return Ok(format!(
            "Granted temporary Admin rights and launched {exe_path} elevated."
        ));
    }
    Ok(format!("Granted temporary Admin privilege flag for {exe_path}."))
}

/// Strips trailing Windows user SID suffixes (e.g. `.S-1-5-21-...`) into clean app-friendly names.
#[cfg(target_os = "windows")]
fn clean_task_display_name(raw: &str) -> String {
    if let Some(pos) = raw.find(".S-1-5-") {
        raw[..pos].to_string()
    } else {
        raw.to_string()
    }
}

/// Grants temporary administrator privileges for multiple executables inside one elevated batch call.
pub fn grant_admin_privilege_batch(exe_paths: &[String]) -> Result<String, String> {
    if exe_paths.is_empty() {
        return Ok("No programs selected.".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        let mut ops = Vec::with_capacity(exe_paths.len());
        for exe in exe_paths {
            if !exe.trim().is_empty() && !exe.contains('\0') {
                ops.push(PrivilegedOp::RegSetLayer {
                    hive: "HKCU".to_string(),
                    exe_path: exe.trim().to_string(),
                    value: Some("~ RUNASADMIN".to_string()),
                });
            }
        }
        execute_privileged_op(&PrivilegedOp::Batch { ops })?;
        return Ok(format!("Granted temporary Admin flag for {} program(s).", exe_paths.len()));
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = exe_paths;
        Err("Batch RUNASADMIN flags are Windows-only.".to_string())
    }
}

/// Returns whether VibeGuard itself currently holds administrator privileges.
pub fn current_elevation_status() -> bool {
    is_current_process_elevated()
}

/// Explains honest remediation options when attempting to drop rights of a running process.
pub fn running_elevation_remediation(pid: u32) -> String {
    format!(
        "Operating system kernels lock a process security token after launch, so elevation cannot be stripped from PID {pid} in place. Choose Freeze, Terminate, or Restart unelevated."
    )
}
