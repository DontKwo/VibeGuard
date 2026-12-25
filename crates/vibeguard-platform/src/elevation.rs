use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Mutex, OnceLock};
#[cfg(target_os = "windows")]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use windows::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(target_os = "windows")]
use windows::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
    PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
};
#[cfg(target_os = "windows")]
use windows::Win32::UI::Shell::{
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW, ShellExecuteW,
};
#[cfg(target_os = "windows")]
use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};
#[cfg(target_os = "windows")]
use windows::core::PCWSTR;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(target_os = "windows")]
const WAIT_INFINITE: u32 = u32::MAX;

/// Schema-validated operations allowed through VibeGuard's elevated helper prompt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrivilegedOp {
    NetshArgs {
        args: Vec<String>,
    },
    PowershellScript {
        script: String,
    },
    RunElevatedApp {
        executable: String,
        args: Vec<String>,
    },
    RegSetLayer {
        hive: String,
        exe_path: String,
        value: Option<String>,
    },
    SchtasksAction {
        task_name: String,
        enable: bool,
    },
    KillPid {
        pid: u32,
    },
    Batch {
        ops: Vec<PrivilegedOp>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct PrivilegedOpResponse {
    ok: bool,
    output: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionBootstrap {
    token: String,
    parent_pid: u32,
    ready_file: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SessionRequest {
    token: String,
    action: String,
    op: Option<PrivilegedOp>,
}

#[derive(Debug, Clone)]
struct ElevatedSessionHandle {
    addr: SocketAddr,
    token: String,
}

static SESSION_STATE: OnceLock<Mutex<Option<ElevatedSessionHandle>>> = OnceLock::new();

fn session_mutex() -> &'static Mutex<Option<ElevatedSessionHandle>> {
    SESSION_STATE.get_or_init(|| Mutex::new(None))
}

/// Opens an external HTTP or HTTPS URL using the operating system's native handler.
pub fn open_external_url(raw_url: &str) -> Result<(), String> {
    let url = raw_url.trim();
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err("Only http:// and https:// URLs can be opened externally.".to_string());
    }

    #[cfg(target_os = "windows")]
    {
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: Both pointers refer to null-terminated UTF-16 buffers valid across the synchronous call.
        let hinst = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(target.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (hinst.0 as usize) <= 32 {
            return Err(format!(
                "Windows failed opening URL in default browser (code {}).",
                hinst.0 as usize
            ));
        }
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        let status = Command::new("open").arg(url).status().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err("macOS open command returned non-zero status.".to_string());
        }
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        let status = Command::new("xdg-open").arg(url).status().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err("xdg-open returned non-zero status.".to_string());
        }
        return Ok(());
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Err("External URL launch unavailable on this platform.".to_string())
    }
}

/// Returns true when the current process holds Administrator / root privileges.
pub fn is_current_process_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        // SAFETY: Queries read-only TokenElevation flag on current process token.
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elev = TOKEN_ELEVATION::default();
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elev as *mut _ as *mut std::ffi::c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elev.TokenIsElevated != 0
        }
    }

    #[cfg(all(unix, not(target_os = "windows")))]
    {
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .is_some_and(|s| s.trim() == "0")
    }

    #[cfg(not(any(target_os = "windows", unix)))]
    {
        false
    }
}

/// Returns true when either this process is elevated OR an authenticated single-prompt admin session is unlocked.
pub fn is_admin_session_active() -> bool {
    if is_current_process_elevated() {
        return true;
    }
    let Ok(mut guard) = session_mutex().lock() else {
        return false;
    };
    let Some(handle) = guard.clone() else {
        return false;
    };
    if send_session_request(&handle, "ping", None).is_ok() {
        true
    } else {
        *guard = None;
        false
    }
}

/// Prompts UAC once to start a persistent background admin session worker tied to this app's lifetime.
pub fn unlock_admin_session() -> Result<(), String> {
    if is_admin_session_active() {
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let token = format!("{pid:x}-{nonce:x}-{:x}", nonce.wrapping_mul(6364136223846793005));
        let boot_path = std::env::temp_dir().join(format!("vg-sess-boot-{pid}-{nonce}.json"));
        let ready_path = std::env::temp_dir().join(format!("vg-sess-ready-{pid}-{nonce}.txt"));
        let boot = SessionBootstrap {
            token: token.clone(),
            parent_pid: pid,
            ready_file: ready_path.to_string_lossy().into_owned(),
        };
        std::fs::write(&boot_path, serde_json::to_vec(&boot).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;

        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let args = [
            "--elevated-session".to_string(),
            boot_path.to_string_lossy().into_owned(),
        ];
        if let Err(err) = launch_runas_windows_nowait(&exe, &args, false) {
            let _ = std::fs::remove_file(&boot_path);
            let _ = std::fs::remove_file(&ready_path);
            return Err(err);
        }

        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Ok(port_text) = std::fs::read_to_string(&ready_path)
                && let Ok(port) = port_text.trim().parse::<u16>()
            {
                let _ = std::fs::remove_file(&ready_path);
                let _ = std::fs::remove_file(&boot_path);
                let addr = SocketAddr::from(([127, 0, 0, 1], port));
                let handle = ElevatedSessionHandle { addr, token: token.clone() };
                if send_session_request(&handle, "ping", None).is_ok() {
                    if let Ok(mut guard) = session_mutex().lock() {
                        *guard = Some(handle);
                    }
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(80));
        }

        let _ = std::fs::remove_file(&boot_path);
        let _ = std::fs::remove_file(&ready_path);
        Err("Timed out waiting for elevated Admin session helper (UAC cancelled or blocked).".to_string())
    }

    #[cfg(not(target_os = "windows"))]
    {
        Err("Persistent Admin session helper is Windows-only; Unix prompts via pkexec when needed.".to_string())
    }
}

/// Closes any active elevated background session worker cleanly.
pub fn lock_admin_session() {
    let handle = session_mutex().lock().ok().and_then(|mut g| g.take());
    if let Some(h) = handle {
        let _ = send_session_request(&h, "shutdown", None);
    }
}

/// Requests elevation for the interactive desktop app by spawning an elevated copy cleanly.
pub fn relaunch_self_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Failed locating executable: {e}"))?;
    #[cfg(target_os = "windows")]
    {
        launch_runas_windows(&exe, &[], true).map(|_| ())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = exe;
        Err("Interactive elevation prompt is handled via polkit/sudo on Unix.".to_string())
    }
}

/// Executes a schema-validated privileged operation through the active Admin session or single UAC prompt.
pub fn execute_privileged_op(op: &PrivilegedOp) -> Result<String, String> {
    if is_current_process_elevated() {
        return run_privileged_op_direct(op);
    }
    if matches!(op, PrivilegedOp::RegSetLayer { hive, .. } if hive.eq_ignore_ascii_case("HKCU")) {
        return run_privileged_op_direct(op);
    }
    if matches!(op, PrivilegedOp::KillPid { .. })
        && let Ok(msg) = run_privileged_op_direct(op)
    {
        return Ok(msg);
    }

    if let Some(handle) = session_mutex().lock().ok().and_then(|g| g.clone()) {
        match send_session_request(&handle, "exec", Some(op.clone())) {
            Ok(resp) => {
                return if resp.ok {
                    Ok(resp.output)
                } else {
                    Err(resp.output)
                };
            }
            Err(_) => {
                if let Ok(mut guard) = session_mutex().lock() {
                    *guard = None;
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let req_path = std::env::temp_dir().join(format!("vg-priv-req-{pid}-{nonce}.json"));
        let res_path = std::env::temp_dir().join(format!("vg-priv-res-{pid}-{nonce}.json"));
        let req_json = serde_json::to_vec(op).map_err(|e| e.to_string())?;
        std::fs::write(&req_path, &req_json).map_err(|e| e.to_string())?;

        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let args = [
            "--privileged-op".to_string(),
            req_path.to_string_lossy().into_owned(),
            res_path.to_string_lossy().into_owned(),
        ];
        let launch_res = launch_runas_windows(&exe, &args, false);
        let _ = std::fs::remove_file(&req_path);
        let out_bytes = std::fs::read(&res_path);
        let _ = std::fs::remove_file(&res_path);

        launch_res?;
        if let Ok(bytes) = out_bytes
            && let Ok(resp) = serde_json::from_slice::<PrivilegedOpResponse>(&bytes)
        {
            return if resp.ok {
                Ok(resp.output)
            } else {
                Err(resp.output)
            };
        }
        Err("Elevated operation did not produce a status response.".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let req_path = std::env::temp_dir().join(format!("vg-priv-req-{nonce}.json"));
        let res_path = std::env::temp_dir().join(format!("vg-priv-res-{nonce}.json"));
        std::fs::write(&req_path, serde_json::to_vec(op).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let status = Command::new("pkexec")
            .args([
                exe.to_string_lossy().as_ref(),
                "--privileged-op",
                req_path.to_string_lossy().as_ref(),
                res_path.to_string_lossy().as_ref(),
            ])
            .status()
            .map_err(|e| format!("Failed invoking pkexec: {e}"))?;
        let _ = std::fs::remove_file(&req_path);
        let out_bytes = std::fs::read(&res_path);
        let _ = std::fs::remove_file(&res_path);
        if let Ok(bytes) = out_bytes
            && let Ok(resp) = serde_json::from_slice::<PrivilegedOpResponse>(&bytes)
        {
            return if resp.ok { Ok(resp.output) } else { Err(resp.output) };
        }
        if status.success() {
            Ok("Completed elevated operation.".to_string())
        } else {
            Err("Elevation denied or cancelled.".to_string())
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        run_privileged_op_direct(op)
    }
}

/// Handles `--privileged-op` and `--elevated-session` inside elevated helper runs.
pub fn try_dispatch_privileged_op(args: &[String]) -> Option<i32> {
    if args.len() >= 2 && args[0] == "--elevated-session" {
        return Some(run_elevated_session_server(Path::new(&args[1])));
    }
    if args.len() < 3 || args[0] != "--privileged-op" {
        return None;
    }
    let req_path = Path::new(&args[1]);
    let res_path = Path::new(&args[2]);
    let resp = match std::fs::read(req_path)
        .map_err(|e| e.to_string())
        .and_then(|raw| serde_json::from_slice::<PrivilegedOp>(&raw).map_err(|e| e.to_string()))
        .and_then(|op| run_privileged_op_direct(&op))
    {
        Ok(output) => PrivilegedOpResponse { ok: true, output },
        Err(output) => PrivilegedOpResponse { ok: false, output },
    };
    if let Ok(encoded) = serde_json::to_vec(&resp) {
        let _ = std::fs::write(res_path, encoded);
    }
    Some(if resp.ok { 0 } else { 1 })
}

fn send_session_request(
    handle: &ElevatedSessionHandle,
    action: &str,
    op: Option<PrivilegedOp>,
) -> Result<PrivilegedOpResponse, String> {
    let mut stream =
        TcpStream::connect_timeout(&handle.addr, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let req = SessionRequest {
        token: handle.token.clone(),
        action: action.to_string(),
        op,
    };
    let line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    stream
        .write_all(format!("{line}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).map_err(|e| e.to_string())?;
    serde_json::from_str::<PrivilegedOpResponse>(resp_line.trim()).map_err(|e| e.to_string())
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    {
        const STILL_ACTIVE: u32 = 259;
        // SAFETY: Opens limited read handle to parent process and checks exit code cleanly.
        unsafe {
            let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return false;
            };
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code).is_ok();
            let _ = CloseHandle(h);
            ok && code == STILL_ACTIVE
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pid;
        true
    }
}

fn run_elevated_session_server(boot_path: &Path) -> i32 {
    let Ok(raw) = std::fs::read(boot_path) else {
        return 2;
    };
    let _ = std::fs::remove_file(boot_path);
    let Ok(boot) = serde_json::from_slice::<SessionBootstrap>(&raw) else {
        return 3;
    };
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return 4;
    };
    let Ok(local_addr) = listener.local_addr() else {
        return 4;
    };
    if std::fs::write(&boot.ready_file, local_addr.port().to_string()).is_err() {
        return 5;
    }

    let parent_pid = boot.parent_pid;
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(600));
            if !is_pid_alive(parent_pid) {
                std::process::exit(0);
            }
        }
    });

    for incoming in listener.incoming().flatten() {
        let mut reader = BufReader::new(&incoming);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<SessionRequest>(line.trim()) else {
            continue;
        };
        if req.token != boot.token {
            let resp = PrivilegedOpResponse {
                ok: false,
                output: "Unauthorized".to_string(),
            };
            let _ = write_json_line(&incoming, &resp);
            continue;
        }
        if req.action == "ping" {
            let resp = PrivilegedOpResponse {
                ok: true,
                output: "pong".to_string(),
            };
            let _ = write_json_line(&incoming, &resp);
            continue;
        }
        if req.action == "shutdown" {
            let resp = PrivilegedOpResponse {
                ok: true,
                output: "closing".to_string(),
            };
            let _ = write_json_line(&incoming, &resp);
            break;
        }
        let resp = match req.op {
            Some(op) => match run_privileged_op_direct(&op) {
                Ok(output) => PrivilegedOpResponse { ok: true, output },
                Err(output) => PrivilegedOpResponse { ok: false, output },
            },
            None => PrivilegedOpResponse {
                ok: false,
                output: "Missing op payload".to_string(),
            },
        };
        let _ = write_json_line(&incoming, &resp);
    }
    0
}

fn write_json_line(mut stream: &TcpStream, resp: &PrivilegedOpResponse) -> Result<(), String> {
    let encoded = serde_json::to_string(resp).map_err(|e| e.to_string())?;
    stream
        .write_all(format!("{encoded}\n").as_bytes())
        .map_err(|e| e.to_string())
}

fn run_hidden(program: &str, args: &[&str]) -> Result<Output, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output().map_err(|e| format!("{program} failed: {e}"))
}

fn run_privileged_op_direct(op: &PrivilegedOp) -> Result<String, String> {
    match op {
        PrivilegedOp::NetshArgs { args } => {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_hidden("netsh", &refs)?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let msg = if err.is_empty() {
                    String::from_utf8_lossy(&out.stdout).trim().to_string()
                } else {
                    err
                };
                return Err(msg);
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        }
        PrivilegedOp::PowershellScript { script } => {
            let out = run_hidden(
                "powershell",
                &["-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
            )?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let msg = if err.is_empty() {
                    String::from_utf8_lossy(&out.stdout).trim().to_string()
                } else {
                    err
                };
                return Err(msg);
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        }
        PrivilegedOp::RunElevatedApp { executable, args } => {
            if executable.trim().is_empty() || executable.contains('\0') {
                return Err("Invalid executable path.".to_string());
            }
            #[cfg(target_os = "windows")]
            {
                launch_runas_windows(Path::new(executable), args, false)?;
                return Ok(format!("Launched {executable} with temporary elevation."));
            }
            #[cfg(not(target_os = "windows"))]
            {
                let child = Command::new(executable)
                    .args(args)
                    .spawn()
                    .map_err(|e| e.to_string())?;
                return Ok(format!("Launched elevated PID {}.", child.id()));
            }
        }
        PrivilegedOp::RegSetLayer { hive, exe_path, value } => {
            #[cfg(target_os = "windows")]
            {
                let root_hive = if hive.eq_ignore_ascii_case("HKLM") {
                    "HKLM"
                } else {
                    "HKCU"
                };
                let key = format!(
                    r"{root_hive}\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
                );
                let out = match value {
                    Some(val) => run_hidden(
                        "reg",
                        &["add", &key, "/v", exe_path, "/t", "REG_SZ", "/d", val, "/f"],
                    )?,
                    None => run_hidden("reg", &["delete", &key, "/v", exe_path, "/f"])?,
                };
                if !out.status.success() {
                    return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                }
                Ok("Updated Windows compatibility elevation layer.".to_string())
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (hive, exe_path, value);
                Err("AppCompatFlags registry layers only exist on Windows.".to_string())
            }
        }
        PrivilegedOp::SchtasksAction { task_name, enable } => {
            #[cfg(target_os = "windows")]
            {
                let flag = if *enable { "/ENABLE" } else { "/DISABLE" };
                let out = run_hidden("schtasks", &["/Change", "/TN", task_name, flag])?;
                if !out.status.success() {
                    return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                }
                Ok(format!(
                    "{} scheduled task {}.",
                    if *enable { "Enabled" } else { "Disabled" },
                    task_name
                ))
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (task_name, enable);
                Err("Scheduled task control uses systemd/launchd on Unix.".to_string())
            }
        }
        PrivilegedOp::KillPid { pid } => {
            if *pid <= 4 {
                return Err("Refusing to terminate critical OS PID.".to_string());
            }
            #[cfg(target_os = "windows")]
            {
                let out = run_hidden("taskkill", &["/F", "/PID", &pid.to_string()])?;
                if !out.status.success() {
                    return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                }
                Ok(format!("Terminated PID {pid}."))
            }
            #[cfg(not(target_os = "windows"))]
            {
                let out = run_hidden("kill", &["-TERM", &pid.to_string()])?;
                if !out.status.success() {
                    return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                }
                Ok(format!("Terminated PID {pid}."))
            }
        }
        PrivilegedOp::Batch { ops } => {
            let mut outputs = Vec::new();
            for item in ops {
                match run_privileged_op_direct(item) {
                    Ok(msg) if !msg.is_empty() => outputs.push(msg),
                    Ok(_) => {}
                    Err(err) => outputs.push(format!("Warning: {err}")),
                }
            }
            Ok(outputs.join("\n"))
        }
    }
}

#[cfg(target_os = "windows")]
fn quote_win_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if arg.is_empty() || arg.contains([' ', '\t', '"']) {
                let escaped = arg.replace('"', "\\\"");
                format!("\"{escaped}\"")
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_os = "windows")]
fn launch_runas_windows_nowait(exe: &Path, args: &[String], visible: bool) -> Result<(), String> {
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params_str = quote_win_args(args);
    let params: Vec<u16> = params_str
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: 0,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: if params_str.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(params.as_ptr())
        },
        nShow: if visible { SW_SHOWNORMAL.0 } else { SW_HIDE.0 },
        ..Default::default()
    };
    // SAFETY: SHELLEXECUTEINFOW pointers refer to null-terminated buffers valid for ShellExecuteExW.
    unsafe {
        if ShellExecuteExW(&mut info).is_err() {
            return Err("Elevation cancelled by user or UAC failed.".to_string());
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn launch_runas_windows(exe: &Path, args: &[String], visible: bool) -> Result<u32, String> {
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params_str = quote_win_args(args);
    let params: Vec<u16> = params_str
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: if params_str.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(params.as_ptr())
        },
        nShow: if visible { SW_SHOWNORMAL.0 } else { SW_HIDE.0 },
        ..Default::default()
    };

    // SAFETY: SHELLEXECUTEINFOW pointers reference valid stack/heap UTF-16 buffers during the call.
    unsafe {
        if ShellExecuteExW(&mut info).is_err() {
            return Err("Elevation cancelled by user or UAC failed.".to_string());
        }
        if visible || info.hProcess.is_invalid() {
            if !info.hProcess.is_invalid() {
                let _ = CloseHandle(info.hProcess);
            }
            return Ok(0);
        }
        WaitForSingleObject(info.hProcess, WAIT_INFINITE);
        let mut exit_code = 0u32;
        let _ = GetExitCodeProcess(info.hProcess, &mut exit_code);
        let _ = CloseHandle(info.hProcess);
        Ok(exit_code)
    }
}
