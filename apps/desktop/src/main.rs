#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

use serde::Serialize;
use vibeguard_core::Scanner;
use vibeguard_core::types::{EngineProfile, ScanLimits, ScanReport, Verdict, VirtualEntry};
use vibeguard_platform::admin_ctrl::{elevated_processes, list_startup_entries, running_elevation_remediation};
use vibeguard_platform::network::{apply_network_block, clear_network_block, set_panic_lockdown};
use vibeguard_platform::process_ctrl::{
    GroupActionPreview, ProcessTreeNode, build_process_tree, mutate_process_group,
    preview_group_action,
};
use vibeguard_platform::sandbox::{
    IsolationStrength, SandboxPolicy, current_isolation_strength, launch_sandboxed,
};
use vibeguard_platform::watchers::{capture_directory_snapshot, default_downloads_dir};
use vibeguard_platform::{
    PlatformCapabilities, ProcessEntry, ProcessGroup, SandboxPreset, StartupEntry,
    detect_capabilities, group_processes, list_processes, read_download_origin,
};
use vibeguard_policy::{NetworkMedium, PolicyStore, QuarantineRecord, default_state_dir};

#[derive(Serialize)]
struct ProcessSnapshot {
    processes: Vec<ProcessEntry>,
    groups: Vec<ProcessGroup>,
    tree: Vec<ProcessTreeNode>,
}

#[derive(Serialize)]
struct AdminSnapshot {
    elevated: Vec<ProcessEntry>,
    startup: Vec<StartupEntry>,
    remediation_note: String,
}

#[derive(Serialize)]
struct SandboxInfo {
    strength: IsolationStrength,
    presets: Vec<SandboxPolicy>,
}

#[derive(Serialize)]
struct ExtrasSnapshot {
    downloads_dir: Option<String>,
    downloads_file_count: usize,
    quarantine: Vec<QuarantineRecord>,
}

#[derive(serde::Deserialize)]
struct JsVirtualFile {
    path: String,
    data: Vec<u8>,
}

#[tauri::command]
fn scan_bytes_ipc(name: String, bytes: Vec<u8>, path_hint: Option<String>) -> Result<ScanReport, String> {
    let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default())?;
    let origin = path_hint
        .as_deref()
        .and_then(|raw| read_download_origin(std::path::Path::new(raw)));
    Ok(scanner.scan_bytes(&name, &bytes, origin, &[]))
}

#[tauri::command]
fn scan_tree_ipc(root_name: String, entries: Vec<JsVirtualFile>) -> Result<ScanReport, String> {
    let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default())?;
    let converted: Vec<VirtualEntry> = entries
        .into_iter()
        .map(|item| VirtualEntry {
            path: item.path,
            data: item.data,
        })
        .collect();
    Ok(scanner.scan_virtual_tree(&root_name, &converted, None))
}

#[tauri::command]
fn get_capabilities_ipc() -> PlatformCapabilities {
    detect_capabilities(false)
}

#[tauri::command]
fn list_processes_ipc() -> ProcessSnapshot {
    let processes = list_processes();
    let groups = group_processes(&processes);
    let tree = build_process_tree(&processes);
    ProcessSnapshot {
        processes,
        groups,
        tree,
    }
}

#[tauri::command]
fn preview_group_action_ipc(action: String, pids: Vec<u32>) -> GroupActionPreview {
    let processes = list_processes();
    preview_group_action(&action, &pids, &processes)
}

#[tauri::command]
fn mutate_group_ipc(action: String, pids: Vec<u32>) -> Result<usize, String> {
    mutate_process_group(&action, &pids)
}

#[tauri::command]
fn apply_network_block_ipc(
    rule_id: String,
    app_path: String,
    medium: NetworkMedium,
) -> Result<String, String> {
    apply_network_block(&rule_id, &app_path, medium)
}

#[tauri::command]
fn clear_network_block_ipc(rule_id: String) -> Result<String, String> {
    clear_network_block(&rule_id)
}

#[tauri::command]
fn set_panic_lockdown_ipc(enable: bool) -> Result<String, String> {
    set_panic_lockdown(enable)
}

#[tauri::command]
fn get_admin_snapshot_ipc() -> AdminSnapshot {
    let processes = list_processes();
    let elevated = elevated_processes(&processes);
    let startup = list_startup_entries();
    let sample_pid = elevated.first().map(|p| p.pid).unwrap_or(0);
    AdminSnapshot {
        elevated,
        startup,
        remediation_note: running_elevation_remediation(sample_pid),
    }
}

#[tauri::command]
fn get_sandbox_info_ipc() -> SandboxInfo {
    SandboxInfo {
        strength: current_isolation_strength(),
        presets: vec![
            SandboxPolicy::from_preset(SandboxPreset::StrictOffline),
            SandboxPolicy::from_preset(SandboxPreset::BuildRepo),
            SandboxPolicy::from_preset(SandboxPreset::BrowserDocument),
        ],
    }
}

#[tauri::command]
fn launch_sandboxed_ipc(
    executable: String,
    args: Vec<String>,
    preset: SandboxPreset,
    allow_network: bool,
) -> Result<u32, String> {
    let mut policy = SandboxPolicy::from_preset(preset);
    policy.allow_network = allow_network;
    launch_sandboxed(&executable, &args, &policy)
}

#[tauri::command]
fn get_extras_snapshot_ipc() -> Result<ExtrasSnapshot, String> {
    let downloads = default_downloads_dir();
    let count = downloads
        .as_deref()
        .and_then(|dir| capture_directory_snapshot(dir, 128).ok())
        .map(|snap| snap.len())
        .unwrap_or(0);
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    let quarantine = store.list_quarantine()?;
    Ok(ExtrasSnapshot {
        downloads_dir: downloads.map(|p| p.to_string_lossy().into_owned()),
        downloads_file_count: count,
        quarantine,
    })
}

#[tauri::command]
fn undo_all_ipc() -> Result<usize, String> {
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    let cleared = store.clear_all_rules()?;
    let _ = set_panic_lockdown(false);
    Ok(cleared)
}

fn run_desktop_self_test() -> ExitCode {
    let Ok(scanner) = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default()) else {
        return ExitCode::from(2);
    };
    let eicar = [
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR".as_slice(),
        b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".as_slice(),
    ]
    .concat();
    let report = scanner.scan_bytes("eicar.com", &eicar, None, &[]);
    if report.verdict != Verdict::KnownMalicious {
        return ExitCode::from(3);
    }
    let caps = detect_capabilities(false);
    if caps.features.is_empty() {
        return ExitCode::from(4);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    if std::env::args().any(|arg| arg == "--self-test") {
        return run_desktop_self_test();
    }
    let builder = tauri::Builder::default().invoke_handler(tauri::generate_handler![
        scan_bytes_ipc,
        scan_tree_ipc,
        get_capabilities_ipc,
        list_processes_ipc,
        preview_group_action_ipc,
        mutate_group_ipc,
        apply_network_block_ipc,
        clear_network_block_ipc,
        set_panic_lockdown_ipc,
        get_admin_snapshot_ipc,
        get_sandbox_info_ipc,
        launch_sandboxed_ipc,
        get_extras_snapshot_ipc,
        undo_all_ipc
    ]);
    if builder.run(tauri::generate_context!()).is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
