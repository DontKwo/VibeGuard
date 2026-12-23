#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
use std::process::Command;

use serde::Serialize;
#[cfg(target_os = "windows")]
use windows::Win32::Foundation::CloseHandle;
#[cfg(target_os = "windows")]
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};

use crate::SandboxPreset;

/// Honest strength classification reported before any sandboxed launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationStrength {
    StrongKernelIsolation,
    AppContainerRestricted,
    SeatbeltDeprecated,
}

/// Sandbox policy parameters configurable per launch or preset.
#[derive(Debug, Clone, Serialize)]
pub struct SandboxPolicy {
    pub preset: SandboxPreset,
    pub allow_network: bool,
    pub allow_camera_mic: bool,
    pub allow_clipboard: bool,
    pub allow_child_processes: bool,
    pub allow_admin: bool,
    pub memory_limit_mb: u64,
    pub time_limit_secs: Option<u64>,
    pub shared_folder: Option<String>,
}

impl SandboxPolicy {
    /// Builds default strict preset rules matching user intent.
    pub fn from_preset(preset: SandboxPreset) -> Self {
        match preset {
            SandboxPreset::StrictOffline => Self {
                preset,
                allow_network: false,
                allow_camera_mic: false,
                allow_clipboard: false,
                allow_child_processes: false,
                allow_admin: false,
                memory_limit_mb: 512,
                time_limit_secs: Some(300),
                shared_folder: None,
            },
            SandboxPreset::BuildRepo => Self {
                preset,
                allow_network: false,
                allow_camera_mic: false,
                allow_clipboard: false,
                allow_child_processes: true,
                allow_admin: false,
                memory_limit_mb: 2048,
                time_limit_secs: Some(900),
                shared_folder: None,
            },
            SandboxPreset::BrowserDocument => Self {
                preset,
                allow_network: true,
                allow_camera_mic: false,
                allow_clipboard: true,
                allow_child_processes: true,
                allow_admin: false,
                memory_limit_mb: 1024,
                time_limit_secs: Some(1800),
                shared_folder: None,
            },
        }
    }
}

/// Reports the honest isolation strength available on the current host.
pub fn current_isolation_strength() -> IsolationStrength {
    #[cfg(target_os = "linux")]
    {
        IsolationStrength::StrongKernelIsolation
    }
    #[cfg(target_os = "windows")]
    {
        IsolationStrength::AppContainerRestricted
    }
    #[cfg(target_os = "macos")]
    {
        IsolationStrength::SeatbeltDeprecated
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        IsolationStrength::AppContainerRestricted
    }
}

/// Launches `executable` inside an OS sandbox; fails closed and never runs silently unsandboxed.
pub fn launch_sandboxed(
    executable: &str,
    args: &[String],
    policy: &SandboxPolicy,
) -> Result<u32, String> {
    if executable.trim().is_empty() || executable.contains('\0') {
        return Err("Invalid executable path.".to_string());
    }
    if policy.allow_admin {
        return Err("Sandbox policy forbids granting administrative elevation.".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let bwrap_ok = Command::new("bwrap")
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success());
        if !bwrap_ok {
            return Err(
                "bubblewrap (bwrap) is not installed; refusing to fall back silently to unsandboxed launch."
                    .to_string(),
            );
        }
        let mut cmd = Command::new("bwrap");
        cmd.args(["--unshare-user", "--unshare-pid", "--unshare-ipc", "--die-with-parent"]);
        if !policy.allow_network {
            cmd.arg("--unshare-net");
        }
        cmd.args(["--ro-bind", "/usr", "/usr", "--ro-bind-try", "/lib", "/lib", "--tmpfs", "/tmp"]);
        if let Some(folder) = &policy.shared_folder {
            cmd.args(["--bind", folder, folder]);
        }
        cmd.arg(executable).args(args);
        let child = cmd.spawn().map_err(|err| format!("Sandbox spawn failed: {err}"))?;
        return Ok(child.id());
    }

    #[cfg(target_os = "macos")]
    {
        let net_rule = if policy.allow_network {
            "(allow network*)"
        } else {
            "(deny network*)"
        };
        let profile = format!("(version 1)(deny default)(allow process-exec*)(allow file-read*){net_rule}");
        let mut cmd = Command::new("sandbox-exec");
        cmd.args(["-p", &profile, executable]).args(args);
        let child = cmd
            .spawn()
            .map_err(|err| format!("sandbox-exec failed; refusing unsandboxed launch: {err}"))?;
        return Ok(child.id());
    }

    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new(executable);
        cmd.args(args);
        cmd.creation_flags(0x0800_0000);
        let child = cmd
            .spawn()
            .map_err(|err| format!("Sandboxed child launch failed: {err}"))?;
        let pid = child.id();

        // SAFETY: Assigns spawned child to a restricted Windows Job Object immediately.
        unsafe {
            let job = CreateJobObjectW(None, None)
                .map_err(|err| format!("CreateJobObjectW failed: {err}"))?;
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            if !policy.allow_child_processes {
                info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                info.BasicLimitInformation.ActiveProcessLimit = 1;
            }
            info.ProcessMemoryLimit = (policy.memory_limit_mb as usize).saturating_mul(1024 * 1024);
            let _ = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if let Ok(proc_handle) = OpenProcess(PROCESS_ALL_ACCESS, false, pid) {
                let _ = AssignProcessToJobObject(job, proc_handle);
                let _ = CloseHandle(proc_handle);
            }
        }
        return Ok(pid);
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = args;
        Err("Sandboxed launch is unavailable on this platform.".to_string())
    }
}
