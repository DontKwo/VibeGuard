use std::collections::BTreeMap;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::Command;

use serde::Serialize;

#[cfg(target_os = "windows")]
use windows::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(target_os = "windows")]
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
#[cfg(target_os = "windows")]
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, TerminateProcess,
};

use crate::{ProcessEntry, is_critical_process};

/// Hierarchical process tree node for previewing group freeze and stop actions.
#[derive(Debug, Clone, Serialize)]
pub struct ProcessTreeNode {
    pub pid: u32,
    pub name: String,
    pub is_critical: bool,
    pub children: Vec<ProcessTreeNode>,
}

/// Action preview returned before mutating any running process group.
#[derive(Debug, Clone, Serialize)]
pub struct GroupActionPreview {
    pub action: String,
    pub target_pids: Vec<u32>,
    pub skipped_critical_pids: Vec<u32>,
}

/// Builds a parent/child hierarchy from a flat process snapshot.
pub fn build_process_tree(processes: &[ProcessEntry]) -> Vec<ProcessTreeNode> {
    let mut by_ppid: BTreeMap<u32, Vec<&ProcessEntry>> = BTreeMap::new();
    let mut pid_set = std::collections::HashSet::new();
    for entry in processes {
        pid_set.insert(entry.pid);
        by_ppid.entry(entry.ppid).or_default().push(entry);
    }

    let roots: Vec<&ProcessEntry> = processes
        .iter()
        .filter(|entry| entry.ppid == 0 || entry.ppid == entry.pid || !pid_set.contains(&entry.ppid))
        .collect();

    fn expand(
        entry: &ProcessEntry,
        by_ppid: &BTreeMap<u32, Vec<&ProcessEntry>>,
        depth: usize,
    ) -> ProcessTreeNode {
        let children = if depth >= 16 {
            Vec::new()
        } else {
            by_ppid
                .get(&entry.pid)
                .map(|list| {
                    list.iter()
                        .filter(|child| child.pid != entry.pid)
                        .map(|child| expand(child, by_ppid, depth + 1))
                        .collect()
                })
                .unwrap_or_default()
        };
        ProcessTreeNode {
            pid: entry.pid,
            name: entry.name.clone(),
            is_critical: entry.is_critical,
            children,
        }
    }

    roots
        .into_iter()
        .map(|root| expand(root, &by_ppid, 0))
        .collect()
}

/// Previews which PIDs will be affected vs protected before running freeze/resume/stop.
pub fn preview_group_action(
    action: &str,
    candidate_pids: &[u32],
    processes: &[ProcessEntry],
) -> GroupActionPreview {
    let mut target_pids = Vec::new();
    let mut skipped_critical_pids = Vec::new();

    for &pid in candidate_pids {
        let name = processes
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name.as_str())
            .unwrap_or("");
        if is_critical_process(pid, name) {
            skipped_critical_pids.push(pid);
        } else {
            target_pids.push(pid);
        }
    }

    GroupActionPreview {
        action: action.to_string(),
        target_pids,
        skipped_critical_pids,
    }
}

/// Suspends, resumes, or terminates non-critical target PIDs using native OS primitives.
pub fn mutate_process_group(action: &str, pids: &[u32]) -> Result<usize, String> {
    if pids.iter().any(|&pid| pid <= 4) {
        return Err("Refusing to mutate critical system PID.".to_string());
    }

    #[cfg(target_os = "windows")]
    {
        return mutate_windows(action, pids);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        return mutate_unix(action, pids);
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (action, pids);
        Err("Process mutation unavailable on this platform.".to_string())
    }
}

#[cfg(target_os = "windows")]
fn call_nt_suspend_or_resume(handle: HANDLE, suspend: bool) -> Result<(), String> {
    type NtProcFn = unsafe extern "system" fn(HANDLE) -> i32;
    let proc_name = if suspend {
        windows::core::s!("NtSuspendProcess")
    } else {
        windows::core::s!("NtResumeProcess")
    };
    // SAFETY: ntdll.dll is always loaded in every Win32 process; resolves NtSuspendProcess/NtResumeProcess cleanly.
    unsafe {
        let ntdll = GetModuleHandleW(windows::core::w!("ntdll.dll"))
            .map_err(|err| format!("GetModuleHandleW(ntdll.dll) failed: {err}"))?;
        let proc_addr = GetProcAddress(ntdll, proc_name)
            .ok_or_else(|| "Unable to resolve NtSuspendProcess/NtResumeProcess entrypoint".to_string())?;
        let func: NtProcFn = std::mem::transmute(proc_addr);
        let nt_status = func(handle);
        if nt_status < 0 {
            return Err(format!("NTSTATUS error 0x{:08X}", nt_status as u32));
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn mutate_windows(action: &str, pids: &[u32]) -> Result<usize, String> {
    let mut count = 0usize;
    for &pid in pids {
        if action == "stop" {
            // SAFETY: Handle opened solely for TerminateProcess and closed right after.
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, false, pid)
                    .map_err(|err| format!("OpenProcess({pid}) failed: {err}"))?;
                let res = TerminateProcess(handle, 1);
                let _ = CloseHandle(handle);
                res.map_err(|err| format!("TerminateProcess({pid}) failed: {err}"))?;
            }
            count += 1;
        } else if action == "freeze" || action == "resume" {
            let suspend = action == "freeze";
            // SAFETY: Opens PROCESS_SUSPEND_RESUME, invokes NtSuspendProcess/NtResumeProcess, then closes handle.
            unsafe {
                let handle = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid)
                    .map_err(|err| format!("OpenProcess({pid}) failed: {err}"))?;
                let res = call_nt_suspend_or_resume(handle, suspend);
                let _ = CloseHandle(handle);
                res?;
            }
            count += 1;
        } else {
            return Err(format!("Unsupported process action: {action}"));
        }
    }
    Ok(count)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn mutate_unix(action: &str, pids: &[u32]) -> Result<usize, String> {
    let signal = match action {
        "freeze" => "-STOP",
        "resume" => "-CONT",
        "stop" => "-TERM",
        _ => return Err(format!("Unsupported process action: {action}")),
    };
    let mut count = 0usize;
    for &pid in pids {
        let out = Command::new("kill")
            .args([signal, &pid.to_string()])
            .output()
            .map_err(|err| err.to_string())?;
        if out.status.success() {
            count += 1;
        }
    }
    Ok(count)
}
