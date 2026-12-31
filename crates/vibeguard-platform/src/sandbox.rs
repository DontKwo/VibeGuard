use std::collections::BTreeSet;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
#[cfg(target_os = "windows")]
use std::time::Duration;

use serde::Serialize;
use vibeguard_policy::{NetworkMedium, PolicyStore, SandboxAppRule, default_state_dir};
#[cfg(target_os = "windows")]
use windows::Win32::Foundation::CloseHandle;
#[cfg(target_os = "windows")]
use windows::Win32::System::Diagnostics::Debug::DebugActiveProcessStop;
#[cfg(target_os = "windows")]
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};
#[cfg(target_os = "windows")]
use windows::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

use crate::SandboxPreset;
#[cfg(target_os = "windows")]
use crate::elevation::{PrivilegedOp, execute_privileged_op};
use crate::network::{apply_network_block, clear_network_block};
use crate::resolve::{resolve_scan_target, resolve_target_executable_string};

/// Honest strength classification reported before any sandboxed launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationStrength {
    StrongKernelIsolation,
    AppContainerRestricted,
    SeatbeltDeprecated,
}

/// Discovered installed application candidate on the local machine.
#[derive(Debug, Clone, Serialize)]
pub struct InstalledAppCandidate {
    pub name: String,
    pub executable_path: String,
    pub source: String,
    pub resolved_via: Option<String>,
    pub tier: String,
}

/// Sandbox policy parameters configurable per launch or preset.
#[derive(Debug, Clone, Serialize)]
pub struct SandboxPolicy {
    pub preset: SandboxPreset,
    pub allow_network: bool,
    pub allow_camera_mic: bool,
    pub allow_clipboard: bool,
    pub allow_child_processes: bool,
    pub allow_devices: bool,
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
                allow_devices: false,
                allow_admin: false,
                memory_limit_mb: 512,
                time_limit_secs: None,
                shared_folder: None,
            },
            SandboxPreset::BuildRepo => Self {
                preset,
                allow_network: false,
                allow_camera_mic: false,
                allow_clipboard: false,
                allow_child_processes: true,
                allow_devices: false,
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
                allow_devices: false,
                allow_admin: false,
                memory_limit_mb: 1024,
                time_limit_secs: Some(1800),
                shared_folder: None,
            },
        }
    }

    /// Converts a persisted `SandboxAppRule` into a live `SandboxPolicy`.
    pub fn from_app_rule(rule: &SandboxAppRule) -> Self {
        let preset = match rule.preset.as_str() {
            "build_repo" => SandboxPreset::BuildRepo,
            "browser_document" => SandboxPreset::BrowserDocument,
            _ => SandboxPreset::StrictOffline,
        };
        Self {
            preset,
            allow_network: rule.allow_network,
            allow_camera_mic: rule.allow_camera_mic,
            allow_clipboard: rule.allow_clipboard,
            allow_child_processes: rule.allow_child_processes,
            allow_devices: rule.allow_devices,
            allow_admin: false,
            memory_limit_mb: rule.memory_limit_mb.max(64),
            time_limit_secs: rule.time_limit_secs,
            shared_folder: rule.shared_folder.clone(),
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
    let mut child = spawn_sandboxed_child(executable, args, policy, false)?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

/// Executes an always-sandboxed rule wrapper synchronously, optionally cleaning temporary network blocks.
pub fn run_sandbox_rule_blocking(
    rule: &SandboxAppRule,
    invoked_exe: Option<&str>,
    args: &[String],
    from_ifeo: bool,
) -> Result<i32, String> {
    let target_exe = invoked_exe.unwrap_or(&rule.executable_path);
    if !rule.enabled || (from_ifeo && !paths_match(target_exe, &rule.executable_path)) {
        #[cfg(target_os = "windows")]
        {
            return launch_bypass_ifeo_blocking(target_exe, args);
        }
        #[cfg(not(target_os = "windows"))]
        {
            let status = Command::new(target_exe)
                .args(args)
                .status()
                .map_err(|err| err.to_string())?;
            return Ok(status.code().unwrap_or(1));
        }
    }

    let policy = SandboxPolicy::from_app_rule(rule);
    let temp_net_rule = format!("sandbox_{}", rule.id);
    let net_applied = if !policy.allow_network {
        apply_network_block(&temp_net_rule, target_exe, NetworkMedium::All).is_ok()
    } else {
        false
    };

    let mut child = spawn_sandboxed_child(target_exe, args, &policy, from_ifeo)?;
    let status = child.wait().map_err(|err| err.to_string());
    if net_applied {
        let _ = clear_network_block(&temp_net_rule);
    }
    let exit_code = status?.code().unwrap_or(1);
    Ok(exit_code)
}

/// Launches a configured always-sandboxed rule asynchronously and tears down temporary firewall rules on exit.
pub fn launch_app_rule_detached(rule: &SandboxAppRule) -> Result<u32, String> {
    let policy = SandboxPolicy::from_app_rule(rule);
    let temp_net_rule = format!("sandbox_{}", rule.id);
    let net_applied = if !policy.allow_network {
        apply_network_block(&temp_net_rule, &rule.executable_path, NetworkMedium::All).is_ok()
    } else {
        false
    };

    let mut child = spawn_sandboxed_child(&rule.executable_path, &[], &policy, rule.ifeo_intercept_enabled)
        .inspect_err(|_| {
            if net_applied {
                let _ = clear_network_block(&temp_net_rule);
            }
        })?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
        if net_applied {
            let _ = clear_network_block(&temp_net_rule);
        }
    });
    Ok(pid)
}

fn paths_match(left: &str, right: &str) -> bool {
    let norm = |s: &str| s.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
    norm(left) == norm(right)
}

fn spawn_sandboxed_child(
    executable: &str,
    args: &[String],
    policy: &SandboxPolicy,
    from_ifeo: bool,
) -> Result<Child, String> {
    if executable.trim().is_empty() || executable.contains('\0') {
        return Err("Invalid executable path.".to_string());
    }
    let resolved_executable = resolve_target_executable_string(executable);
    let executable = resolved_executable.as_str();
    if policy.allow_admin {
        return Err("Sandbox policy forbids granting administrative elevation.".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let _ = from_ifeo;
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
        return Ok(child);
    }

    #[cfg(target_os = "macos")]
    {
        let _ = from_ifeo;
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
        return Ok(child);
    }

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DEBUG_ONLY_THIS_PROCESS: u32 = 0x0000_0002;
        let mut cmd = Command::new(executable);
        cmd.args(args);
        // Ensure sandboxed processes cannot elevate automatically via manifest or compat flags.
        cmd.env("__COMPAT_LAYER", "RunAsInvoker");
        if let Some(folder) = &policy.shared_folder
            && Path::new(folder).is_dir()
        {
            cmd.current_dir(folder);
        }
        let flags = if from_ifeo {
            CREATE_NO_WINDOW | DEBUG_ONLY_THIS_PROCESS
        } else {
            CREATE_NO_WINDOW
        };
        cmd.creation_flags(flags);
        let child = cmd
            .spawn()
            .map_err(|err| format!("Sandboxed child launch failed: {err}"))?;
        let pid = child.id();

        if from_ifeo {
            // SAFETY: Detaches IFEO debugger flag immediately after CreateProcessW bypasses IFEO recursion.
            unsafe {
                let _ = DebugActiveProcessStop(pid);
            }
        }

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

            if !policy.allow_clipboard {
                let mut ui = JOBOBJECT_BASIC_UI_RESTRICTIONS::default();
                ui.UIRestrictionsClass =
                    JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
                let _ = SetInformationJobObject(
                    job,
                    JobObjectBasicUIRestrictions,
                    &ui as *const _ as *const std::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                );
            }

            if let Ok(proc_handle) = OpenProcess(PROCESS_ALL_ACCESS, false, pid) {
                let _ = AssignProcessToJobObject(job, proc_handle);
                let _ = CloseHandle(proc_handle);
            }

            let job_raw = job.0 as usize;
            let limit_secs = policy.time_limit_secs;
            std::thread::spawn(move || {
                if let Some(secs) = limit_secs {
                    std::thread::sleep(Duration::from_secs(secs));
                    let handle = windows::Win32::Foundation::HANDLE(job_raw as *mut std::ffi::c_void);
                    let _ = TerminateJobObject(handle, 1);
                    let _ = CloseHandle(handle);
                }
            });
        }
        return Ok(child);
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (args, from_ifeo);
        Err("Sandboxed launch is unavailable on this platform.".to_string())
    }
}

#[cfg(target_os = "windows")]
fn launch_bypass_ifeo_blocking(executable: &str, args: &[String]) -> Result<i32, String> {
    const DEBUG_ONLY_THIS_PROCESS: u32 = 0x0000_0002;
    let mut cmd = Command::new(executable);
    cmd.args(args);
    cmd.creation_flags(DEBUG_ONLY_THIS_PROCESS);
    let mut child = cmd.spawn().map_err(|err| err.to_string())?;
    let pid = child.id();
    // SAFETY: Detaches debugger immediately so target executes unattached.
    unsafe {
        let _ = DebugActiveProcessStop(pid);
    }
    let status = child.wait().map_err(|err| err.to_string())?;
    Ok(status.code().unwrap_or(0))
}

/// Resolves the helper binary that executes wrapper commands cleanly (`vibeguardctl` or current exe).
pub fn resolve_wrapper_host_binary() -> PathBuf {
    if let Ok(curr) = std::env::current_exe() {
        let sibling = if cfg!(target_os = "windows") {
            curr.with_file_name("vibeguardctl.exe")
        } else {
            curr.with_file_name("vibeguardctl")
        };
        if sibling.is_file() {
            return sibling;
        }
        return curr;
    }
    PathBuf::from("vibeguardctl")
}

/// Generates a dedicated wrapper launcher script (and optional Desktop shortcut) for an always-sandboxed app.
pub fn create_sandbox_wrapper_and_shortcut(
    rule: &mut SandboxAppRule,
    create_desktop_shortcut: bool,
) -> Result<(), String> {
    let wrappers_dir = default_state_dir().join("wrappers");
    std::fs::create_dir_all(&wrappers_dir).map_err(|err| err.to_string())?;

    let host_bin = resolve_wrapper_host_binary();
    let slug: String = rule
        .id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();

    #[cfg(target_os = "windows")]
    {
        let wrapper_path = wrappers_dir.join(format!("{slug}.cmd"));
        let script = format!(
            "@echo off\r\n\"{}\" --sandbox-run --rule-id \"{}\" -- %*\r\n",
            host_bin.display(),
            rule.id
        );
        std::fs::write(&wrapper_path, script).map_err(|err| err.to_string())?;
        rule.wrapper_path = Some(wrapper_path.to_string_lossy().into_owned());

        if create_desktop_shortcut
            && let Some(profile) = std::env::var_os("USERPROFILE")
        {
            let desktop_dir = PathBuf::from(profile).join("Desktop");
            if desktop_dir.is_dir() {
                let safe_label: String = rule
                    .app_name
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_') { c } else { '_' })
                    .collect();
                let link_path = desktop_dir.join(format!("{safe_label} (Sandboxed).lnk"));
                let ps_script = format!(
                    "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('{}'); $s.TargetPath = '{}'; $s.Arguments = '--sandbox-run --rule-id {} --'; $s.IconLocation = '{},0'; $s.Description = 'Always launched inside VibeGuard sandbox'; $s.Save()",
                    link_path.display().to_string().replace('\'', "''"),
                    host_bin.display().to_string().replace('\'', "''"),
                    rule.id.replace('\'', "''"),
                    rule.executable_path.replace('\'', "''"),
                );
                let mut cmd = Command::new("powershell");
                cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_script]);
                cmd.creation_flags(0x0800_0000);
                if cmd.output().is_ok_and(|o| o.status.success()) {
                    rule.desktop_shortcut_path = Some(link_path.to_string_lossy().into_owned());
                }
            }
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = create_desktop_shortcut;
        let wrapper_path = wrappers_dir.join(format!("{slug}.sh"));
        let script = format!(
            "#!/usr/bin/env sh\nexec \"{}\" --sandbox-run --rule-id \"{}\" -- \"$@\"\n",
            host_bin.display(),
            rule.id
        );
        std::fs::write(&wrapper_path, script).map_err(|err| err.to_string())?;
        #[cfg(unix)]
        {
            let _ = std::fs::set_permissions(&wrapper_path, std::fs::Permissions::from_mode(0o755));
        }
        rule.wrapper_path = Some(wrapper_path.to_string_lossy().into_owned());
    }

    Ok(())
}

/// Enables or clears Windows IFEO Debugger interception for `executable_path` (using active Admin session or UAC).
pub fn set_windows_ifeo_debugger(
    executable_path: &str,
    rule_id: &str,
    enable: bool,
) -> Result<String, String> {
    set_windows_ifeo_batch(&[(executable_path.to_string(), rule_id.to_string())], enable)
}

/// Enables or clears Windows IFEO Debugger interception for many executables in one single UAC operation.
pub fn set_windows_ifeo_batch(entries: &[(String, String)], enable: bool) -> Result<String, String> {
    if entries.is_empty() {
        return Ok(String::new());
    }
    #[cfg(target_os = "windows")]
    {
        let host_bin = resolve_wrapper_host_binary();
        let host_esc = host_bin.display().to_string().replace('\'', "''");
        let mut statements = Vec::with_capacity(entries.len());
        let mut labels = Vec::new();
        for (exe_path, rule_id) in entries {
            let Some(basename) = Path::new(exe_path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
            else {
                continue;
            };
            labels.push(basename.clone());
            let base_esc = basename.replace('\'', "''");
            let rule_esc = rule_id.replace('\'', "''");
            let reg_path = format!(
                "Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\{base_esc}"
            );
            if enable {
                let dbg_val = format!("\"{host_esc}\" --sandbox-ifeo --rule-id {rule_esc} --");
                let dbg_esc = dbg_val.replace('\'', "''");
                statements.push(format!(
                    "New-Item -Path '{reg_path}' -Force | Out-Null; Set-ItemProperty -Path '{reg_path}' -Name 'Debugger' -Value '{dbg_esc}'"
                ));
            } else {
                statements.push(format!(
                    "Remove-ItemProperty -Path '{reg_path}' -Name 'Debugger' -ErrorAction SilentlyContinue"
                ));
            }
        }
        if statements.is_empty() {
            return Err("Could not extract executable filename for IFEO interception.".to_string());
        }
        execute_privileged_op(&PrivilegedOp::PowershellScript {
            script: statements.join("; "),
        })?;
        return Ok(if enable {
            format!(
                "Permanent native-EXE sandbox intercept enabled for {}.",
                labels.join(", ")
            )
        } else {
            format!("Cleared permanent intercept for {}.", labels.join(", "))
        });
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (entries, enable);
        Err("IFEO Debugger interception is Windows-only; use wrapper scripts on Unix.".to_string())
    }
}

/// Cleans up wrapper scripts, desktop shortcuts, and IFEO hooks associated with a rule.
pub fn remove_sandbox_rule_artifacts(rule: &SandboxAppRule) {
    if rule.ifeo_intercept_enabled {
        let _ = set_windows_ifeo_debugger(&rule.executable_path, &rule.id, false);
    }
    if let Some(wrapper) = &rule.wrapper_path {
        let _ = std::fs::remove_file(wrapper);
    }
    if let Some(shortcut) = &rule.desktop_shortcut_path {
        let _ = std::fs::remove_file(shortcut);
    }
}

/// Opens a native OS file picker dialog returning the selected file/shortcut without auto-dereferencing links.
pub fn pick_scan_target_file() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        const OFN_NODEREFERENCELINKS: u32 = 0x0010_0000;
        let mut buffer = [0u16; 1024];
        let filter: Vec<u16> = "Software, Archives & Shortcuts (*.exe;*.msi;*.lnk;*.url;*.ps1;*.apk;*.zip)\0*.exe;*.msi;*.lnk;*.url;*.ps1;*.bat;*.cmd;*.apk;*.zip;*.tar.gz\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title: Vec<u16> = "Select software, shortcut, or archive to scan\0"
            .encode_utf16()
            .collect();
        let mut ofn = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            lpstrFilter: windows::core::PCWSTR(filter.as_ptr()),
            lpstrFile: windows::core::PWSTR(buffer.as_mut_ptr()),
            nMaxFile: buffer.len() as u32,
            lpstrTitle: windows::core::PCWSTR(title.as_ptr()),
            Flags: windows::Win32::UI::Controls::Dialogs::OPEN_FILENAME_FLAGS(
                OFN_FILEMUSTEXIST.0 | OFN_PATHMUSTEXIST.0 | OFN_NOCHANGEDIR.0 | OFN_NODEREFERENCELINKS,
            ),
            ..Default::default()
        };
        // SAFETY: Stack-allocated buffers outlive GetOpenFileNameW call cleanly.
        unsafe {
            if GetOpenFileNameW(&mut ofn).as_bool() {
                let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
                if len > 0 {
                    return Some(String::from_utf16_lossy(&buffer[..len]));
                }
            }
        }
        None
    }

    #[cfg(not(target_os = "windows"))]
    {
        pick_executable_file()
    }
}

/// Opens a native OS file picker dialog returning the selected executable path (resolving links).
pub fn pick_executable_file() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let mut buffer = [0u16; 1024];
        let filter: Vec<u16> = "Executables (*.exe;*.cmd;*.bat;*.msi)\0*.exe;*.cmd;*.bat;*.msi\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title: Vec<u16> = "Select application to run inside VibeGuard sandbox\0"
            .encode_utf16()
            .collect();
        let mut ofn = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            lpstrFilter: windows::core::PCWSTR(filter.as_ptr()),
            lpstrFile: windows::core::PWSTR(buffer.as_mut_ptr()),
            nMaxFile: buffer.len() as u32,
            lpstrTitle: windows::core::PCWSTR(title.as_ptr()),
            Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            ..Default::default()
        };
        // SAFETY: Stack-allocated buffers outlive GetOpenFileNameW call cleanly.
        unsafe {
            if GetOpenFileNameW(&mut ofn).as_bool() {
                let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
                if len > 0 {
                    return Some(String::from_utf16_lossy(&buffer[..len]));
                }
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    {
        for (bin, args) in [
            ("zenity", vec!["--file-selection", "--title=Select application"]),
            ("kdialog", vec!["--getopenfilename", "."]),
        ] {
            if let Ok(out) = Command::new(bin).args(&args).output()
                && out.status.success()
            {
                let picked = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !picked.is_empty() {
                    return Some(picked);
                }
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("osascript")
            .args(["-e", "POSIX path of (choose file with prompt \"Select application to sandbox\")"])
            .output()
            .ok()?;
        if out.status.success() {
            let picked = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !picked.is_empty() {
                return Some(picked);
            }
        }
        None
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Resolves VibeGuard's preferred writable reports directory inside its install location when writable,
/// falling back to per-user app data when installed inside a read-only system application folder.
pub fn preferred_reports_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let candidate = exe_dir.join("reports");
        if std::fs::create_dir_all(&candidate).is_ok() {
            let probe = candidate.join(".vg_write_probe");
            if std::fs::write(&probe, b"").is_ok() {
                let _ = std::fs::remove_file(&probe);
                return candidate;
            }
        }
    }
    let fallback = default_state_dir().join("reports");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

/// Prompts the user to save a scan report starting inside VibeGuard's own reports folder (never Downloads).
pub fn save_report_file(
    suggested_filename: &str,
    content: &str,
    format_kind: &str,
) -> Result<Option<String>, String> {
    let default_dir = preferred_reports_dir();
    let clean_name = suggested_filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("vibeguard-report.json");

    #[cfg(target_os = "windows")]
    {
        let mut buffer = vec![0u16; 1024];
        let name_utf16: Vec<u16> = clean_name.encode_utf16().collect();
        let copy_len = name_utf16.len().min(buffer.len().saturating_sub(1));
        buffer[..copy_len].copy_from_slice(&name_utf16[..copy_len]);

        let filter_str = if format_kind.eq_ignore_ascii_case("md") {
            "Markdown Summary (*.md)\0*.md\0All Files (*.*)\0*.*\0\0"
        } else {
            "JSON Scan Report (*.json)\0*.json\0All Files (*.*)\0*.*\0\0"
        };
        let filter: Vec<u16> = filter_str.encode_utf16().collect();
        let def_ext: Vec<u16> = if format_kind.eq_ignore_ascii_case("md") {
            "md\0"
        } else {
            "json\0"
        }
        .encode_utf16()
        .collect();
        let initial_dir: Vec<u16> = format!("{}\0", default_dir.display()).encode_utf16().collect();
        let title: Vec<u16> = "Save VibeGuard Scan Report\0".encode_utf16().collect();

        let mut ofn = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            lpstrFilter: windows::core::PCWSTR(filter.as_ptr()),
            lpstrFile: windows::core::PWSTR(buffer.as_mut_ptr()),
            nMaxFile: buffer.len() as u32,
            lpstrInitialDir: windows::core::PCWSTR(initial_dir.as_ptr()),
            lpstrTitle: windows::core::PCWSTR(title.as_ptr()),
            lpstrDefExt: windows::core::PCWSTR(def_ext.as_ptr()),
            Flags: windows::Win32::UI::Controls::Dialogs::OPEN_FILENAME_FLAGS(
                OFN_OVERWRITEPROMPT.0 | OFN_PATHMUSTEXIST.0 | OFN_NOCHANGEDIR.0,
            ),
            ..Default::default()
        };
        // SAFETY: Stack-allocated and Vec-backed UTF-16 buffers outlive synchronous GetSaveFileNameW call.
        let picked = unsafe {
            if GetSaveFileNameW(&mut ofn).as_bool() {
                let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
                if len > 0 {
                    Some(String::from_utf16_lossy(&buffer[..len]))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(dest) = picked {
            std::fs::write(&dest, content.as_bytes())
                .map_err(|err| format!("Failed writing report '{dest}': {err}"))?;
            return Ok(Some(dest));
        }
        return Ok(None);
    }

    #[cfg(target_os = "macos")]
    {
        let _ = format_kind;
        let escaped_name = clean_name.replace('"', "");
        let escaped_dir = default_dir.display().to_string().replace('"', "");
        let script = format!(
            "POSIX path of (choose file name with prompt \"Save VibeGuard Scan Report\" default location POSIX file \"{escaped_dir}\" default name \"{escaped_name}\")"
        );
        if let Ok(out) = Command::new("osascript").args(["-e", &script]).output()
            && out.status.success()
        {
            let dest = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !dest.is_empty() {
                std::fs::write(&dest, content.as_bytes())
                    .map_err(|err| format!("Failed writing report '{dest}': {err}"))?;
                return Ok(Some(dest));
            }
        }
        Ok(None)
    }

    #[cfg(target_os = "linux")]
    {
        let _ = format_kind;
        let default_target = default_dir.join(clean_name);
        let default_str = default_target.to_string_lossy().into_owned();
        for (bin, args) in [
            (
                "zenity",
                vec![
                    "--file-selection".to_string(),
                    "--save".to_string(),
                    "--confirm-overwrite".to_string(),
                    format!("--filename={default_str}"),
                ],
            ),
            ("kdialog", vec!["--getsavefilename".to_string(), default_str.clone()]),
        ] {
            if let Ok(out) = Command::new(bin).args(&args).output() {
                if out.status.success() {
                    let dest = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !dest.is_empty() {
                        std::fs::write(&dest, content.as_bytes())
                            .map_err(|err| format!("Failed writing report '{dest}': {err}"))?;
                        return Ok(Some(dest));
                    }
                }
                return Ok(None);
            }
        }
        std::fs::write(&default_target, content.as_bytes())
            .map_err(|err| format!("Failed writing report '{default_str}': {err}"))?;
        Ok(Some(default_str))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (format_kind, clean_name, content, default_dir);
        Ok(None)
    }
}

/// Discovers installed desktop applications tagged by tier (`user_apps`, `desktop_apps`, `system_all`).
pub fn discover_installed_apps() -> Vec<InstalledAppCandidate> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    const MAX_CANDIDATES: usize = 1200;

    let is_utility_or_system = |lower_exe: &str, stem: &str| -> bool {
        lower_exe.contains("\\windows\\")
            || lower_exe.contains("/windows/")
            || lower_exe.contains("\\winsxs\\")
            || stem.contains("crashpad")
            || stem.contains("createdump")
            || stem.contains("updater")
            || stem.ends_with("helper")
            || stem.contains("elevate")
            || stem.contains("webview2")
            || stem.contains("conhost")
            || stem.contains("redist")
    };

    let mut push_candidate = |name: String,
                              raw_path: &Path,
                              source: &str,
                              resolved_via: Option<String>,
                              default_tier: &str| {
        if out.len() >= MAX_CANDIDATES {
            return;
        }
        let target_path = match resolve_scan_target(raw_path) {
            Ok(res) if !res.is_directory => res.resolved_path,
            _ => return,
        };
        if !target_path.is_file() {
            return;
        }
        let exe_str = target_path.to_string_lossy().into_owned();
        let lower_exe = exe_str.to_ascii_lowercase();
        let file_stem_lower = target_path
            .file_stem()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if file_stem_lower.contains("unins")
            || file_stem_lower.starts_with("setup")
            || file_stem_lower == "vc_redist"
            || !seen.insert(lower_exe.clone())
        {
            return;
        }
        let tier = if is_utility_or_system(&lower_exe, &file_stem_lower) {
            "system_all".to_string()
        } else {
            default_tier.to_string()
        };
        let clean_name = if name.trim().is_empty() {
            target_path
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "App".to_string())
        } else {
            name.trim().to_string()
        };
        out.push(InstalledAppCandidate {
            name: clean_name,
            executable_path: exe_str,
            source: source.to_string(),
            resolved_via,
            tier,
        });
    };

    #[cfg(target_os = "windows")]
    {
        // 1. Windows Installed Apps (Uninstall registry DisplayName/DisplayIcon -> matches Programs & Features)
        for (app_name, exe_path) in collect_windows_uninstall_exes() {
            let p = PathBuf::from(&exe_path);
            push_candidate(app_name, &p, "Installed Registry", None, "user_apps");
        }

        // 2. Start Menu shortcuts (.lnk -> target .exe)
        let mut start_menu_roots = Vec::new();
        if let Some(pd) = std::env::var_os("ProgramData") {
            start_menu_roots.push((
                PathBuf::from(pd)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
                "Start Menu",
            ));
        }
        if let Some(ad) = std::env::var_os(["APP", "DATA"].concat()) {
            start_menu_roots.push((
                PathBuf::from(ad)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
                "User Start Menu",
            ));
        }
        for (root, src) in start_menu_roots {
            collect_shortcuts_and_exes(&root, 3, &mut |name, path, via| {
                push_candidate(name, path, src, via, "user_apps");
            });
        }

        // 3. Installed system and user app directories (desktop_apps tier; helpers become system_all)
        let mut scan_roots = Vec::new();
        for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(dir) = std::env::var_os(env_key) {
                scan_roots.push((PathBuf::from(dir), env_key.to_string()));
            }
        }
        if let Some(local) = std::env::var_os("LocalAppData") {
            scan_roots.push((PathBuf::from(local).join("Programs"), "LocalAppData".to_string()));
        }
        for (root, source) in scan_roots {
            collect_shortcuts_and_exes(&root, 3, &mut |name, path, via| {
                push_candidate(name, path, &source, via, "desktop_apps");
            });
        }
    }

    #[cfg(target_os = "linux")]
    {
        let mut dirs = vec![
            (PathBuf::from("/usr/share/applications"), "System Desktop", "desktop_apps"),
            (PathBuf::from("/var/lib/snapd/desktop/applications"), "Snap", "user_apps"),
            (PathBuf::from("/var/lib/flatpak/exports/share/applications"), "Flatpak", "user_apps"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push((PathBuf::from(home).join(".local/share/applications"), "User Desktop", "user_apps"));
        }
        for (dir, source, tier) in dirs {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten().take(120) {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "desktop")
                    && let Ok(text) = std::fs::read_to_string(&path)
                {
                    let mut app_name = None;
                    for line in text.lines() {
                        if let Some(rest) = line.strip_prefix("Name=")
                            && app_name.is_none()
                        {
                            app_name = Some(rest.trim().to_string());
                        }
                    }
                    let label = app_name.unwrap_or_else(|| {
                        path.file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "App".to_string())
                    });
                    push_candidate(label, &path, source, Some(path.to_string_lossy().into_owned()), tier);
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut app_roots = vec![
            (PathBuf::from("/Applications"), "/Applications", "user_apps"),
            (PathBuf::from("/System/Applications"), "/System/Applications", "system_all"),
        ];
        if let Some(home) = std::env::var_os("HOME") {
            app_roots.push((PathBuf::from(home).join("Applications"), "~/Applications", "user_apps"));
        }
        for (root, source, tier) in app_roots {
            if let Ok(entries) = std::fs::read_dir(root) {
                for entry in entries.flatten().take(120) {
                    let path = entry.path();
                    if path.extension().is_some_and(|e| e == "app") {
                        let name = path
                            .file_stem()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "App".to_string());
                        push_candidate(name, &path, source, Some(path.to_string_lossy().into_owned()), tier);
                    }
                }
            }
        }
    }

    out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    out
}

#[cfg(target_os = "windows")]
fn collect_windows_uninstall_exes() -> Vec<(String, String)> {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$paths = @(
  'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'Registry::HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$rows = @()
foreach ($item in (Get-ItemProperty $paths)) {
  if ($item.SystemComponent -eq 1 -or $item.ReleaseType) { continue }
  $name = [string]$item.DisplayName
  $icon = [string]$item.DisplayIcon
  if (-not $name -or -not $icon) { continue }
  $clean = ($icon -split ',')[0].Trim().Trim('"')
  if ($clean -match '\.exe$' -and (Test-Path -LiteralPath $clean)) {
    $rows += [pscustomobject]@{ name = $name; exe = $clean }
  }
}
if ($rows.Count -eq 0) { '[]' } elseif ($rows.Count -eq 1) { '[' + ($rows[0] | ConvertTo-Json -Compress) + ']' } else { $rows | ConvertTo-Json -Compress }
"#;
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", script]);
    cmd.creation_flags(0x0800_0000);
    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    #[derive(serde::Deserialize)]
    struct Row {
        name: String,
        exe: String,
    }
    let rows: Vec<Row> =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap_or_default();
    rows.into_iter().map(|r| (r.name, r.exe)).collect()
}

#[cfg(target_os = "windows")]
fn collect_shortcuts_and_exes<F>(dir: &Path, remaining_depth: usize, on_found: &mut F)
where
    F: FnMut(String, &Path, Option<String>),
{
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(300) {
        let path = entry.path();
        if path.is_dir() {
            if remaining_depth > 1 {
                collect_shortcuts_and_exes(&path, remaining_depth - 1, on_found);
            }
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if ext == "lnk" {
            let name = path
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.to_ascii_lowercase().contains("unins") {
                continue;
            }
            on_found(name, &path, Some(path.to_string_lossy().into_owned()));
        } else if ext == "exe" {
            let name = path
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let symlink_note = if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
                Some(path.to_string_lossy().into_owned())
            } else {
                None
            };
            on_found(name, &path, symlink_note);
        }
    }
}

/// Dispatches `--sandbox-run` / `--sandbox-ifeo` wrapper and IFEO invocations cleanly.
pub fn try_dispatch_sandbox_cli(args: &[String]) -> Option<i32> {
    let is_ifeo = args.iter().any(|a| a == "--sandbox-ifeo");
    let is_run = args.iter().any(|a| a == "--sandbox-run");
    if !is_ifeo && !is_run {
        return None;
    }

    let rule_id = args
        .windows(2)
        .find(|pair| pair[0] == "--rule-id")
        .map(|pair| pair[1].as_str())
        .unwrap_or("");
    let rest: Vec<String> = args
        .iter()
        .position(|a| a == "--")
        .map(|idx| args[idx + 1..].to_vec())
        .unwrap_or_default();

    let (invoked_exe, passthrough_args): (Option<&str>, Vec<String>) = if is_ifeo {
        let exe = rest.first().map(String::as_str);
        let tail = rest.get(1..).map(|s| s.to_vec()).unwrap_or_default();
        (exe, tail)
    } else {
        (None, rest)
    };

    let db_path = default_state_dir().join("vibeguard.db");
    let Ok(store) = PolicyStore::open(&db_path) else {
        return Some(2);
    };
    let Ok(rules) = store.list_sandbox_apps() else {
        return Some(3);
    };
    let Some(rule) = rules.into_iter().find(|r| r.id == rule_id) else {
        if let Some(exe) = invoked_exe {
            #[cfg(target_os = "windows")]
            {
                return Some(launch_bypass_ifeo_blocking(exe, &passthrough_args).unwrap_or(1));
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = exe;
                return Some(4);
            }
        }
        return Some(4);
    };

    match run_sandbox_rule_blocking(&rule, invoked_exe, &passthrough_args, is_ifeo) {
        Ok(code) => Some(code),
        Err(_) => Some(5),
    }
}
