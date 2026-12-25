#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use vibeguard_core::Scanner;
use vibeguard_core::types::{EngineProfile, ScanLimits, ScanReport, Verdict, VirtualEntry};
use vibeguard_platform::admin_ctrl::{elevated_processes, list_startup_entries, running_elevation_remediation};
use vibeguard_platform::network::{apply_network_block, clear_network_block, set_panic_lockdown};
use vibeguard_platform::process_ctrl::{
    GroupActionPreview, ProcessTreeNode, build_process_tree, mutate_process_group,
    preview_group_action,
};
use vibeguard_platform::resolve::{resolve_target_executable_string, scan_disk_target};
use vibeguard_platform::sandbox::{
    InstalledAppCandidate, IsolationStrength, SandboxPolicy, create_sandbox_wrapper_and_shortcut,
    current_isolation_strength, discover_installed_apps, launch_app_rule_detached, launch_sandboxed,
    pick_executable_file, pick_scan_target_file, remove_sandbox_rule_artifacts,
    set_windows_ifeo_debugger, try_dispatch_sandbox_cli,
};
use vibeguard_platform::virustotal::{VirusTotalReview, lookup_virustotal_hash};
use vibeguard_platform::watchers::{capture_directory_snapshot, default_downloads_dir};
use vibeguard_platform::{
    PlatformCapabilities, ProcessEntry, ProcessGroup, SandboxPreset, StartupEntry,
    build_runtime_eicar, detect_capabilities, group_processes, list_processes, read_download_origin,
};
use vibeguard_policy::{
    NetworkMedium, PolicyStore, QuarantineRecord, SandboxAppRule, TimedRuleRecord,
    decode_quarantine_blob, default_state_dir, encode_quarantine_blob, hash_file_sha256,
};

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
async fn scan_path_ipc(path: String) -> Result<ScanReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default())?;
        scan_disk_target(&scanner, std::path::Path::new(&path))
    })
    .await
    .map_err(|err| format!("Scan task aborted: {err}"))?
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

#[derive(Serialize)]
struct SavedSandboxAppResult {
    rule: SandboxAppRule,
    status_note: String,
}

#[derive(serde::Deserialize)]
struct SaveSandboxAppInput {
    id: String,
    app_name: String,
    executable_path: String,
    preset: String,
    allow_network: bool,
    allow_camera_mic: bool,
    allow_clipboard: bool,
    allow_child_processes: bool,
    memory_limit_mb: u64,
    time_limit_secs: Option<u64>,
    shared_folder: Option<String>,
    create_desktop_shortcut: bool,
    try_ifeo_intercept: bool,
}

#[tauri::command]
fn apply_network_block_ipc(
    rule_id: String,
    app_path: String,
    medium: NetworkMedium,
    duration_secs: Option<u64>,
) -> Result<String, String> {
    let resolved_path = resolve_target_executable_string(&app_path);
    let msg = apply_network_block(&rule_id, &resolved_path, medium)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let expires_at_unix = duration_secs.map(|secs| now_unix.saturating_add(secs as i64));
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    store.upsert_rule(&TimedRuleRecord {
        id: rule_id.clone(),
        kind: "network".to_string(),
        target: resolved_path,
        action: "block".to_string(),
        medium,
        expires_at_unix,
        active: true,
        note: msg.clone(),
    })?;
    if let Some(secs) = duration_secs {
        let rule_clone = rule_id;
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            let _ = clear_network_block(&rule_clone);
            if let Ok(bg_store) = PolicyStore::open(&default_state_dir().join("vibeguard.db"))
                && let Ok(rules) = bg_store.list_rules_by_kind("network")
                && let Some(mut item) = rules.into_iter().find(|r| r.id == rule_clone)
            {
                item.active = false;
                let _ = bg_store.upsert_rule(&item);
            }
        });
    }
    Ok(msg)
}

#[tauri::command]
fn list_network_rules_ipc() -> Result<Vec<TimedRuleRecord>, String> {
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let _ = store.reconcile_rules(now_unix);
    store.list_rules_by_kind("network")
}

#[tauri::command]
fn clear_network_block_ipc(rule_id: String) -> Result<String, String> {
    let msg = clear_network_block(&rule_id)?;
    let db_path = default_state_dir().join("vibeguard.db");
    if let Ok(store) = PolicyStore::open(&db_path) {
        let _ = store.upsert_rule(&TimedRuleRecord {
            id: rule_id,
            kind: "network".to_string(),
            target: String::new(),
            action: "block".to_string(),
            medium: NetworkMedium::All,
            expires_at_unix: None,
            active: false,
            note: msg.clone(),
        });
    }
    Ok(msg)
}

#[tauri::command]
fn set_panic_lockdown_ipc(enable: bool) -> Result<String, String> {
    set_panic_lockdown(enable)
}

#[tauri::command]
fn check_virustotal_ipc(sha256: String, api_key: Option<String>) -> VirusTotalReview {
    let db_path = default_state_dir().join("vibeguard.db");
    let resolved_key = api_key
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .or_else(|| {
            PolicyStore::open(&db_path)
                .ok()
                .and_then(|s| s.get_setting("vt_api_key").ok().flatten())
        });
    lookup_virustotal_hash(&sha256, resolved_key.as_deref())
}

#[tauri::command]
fn get_vt_api_key_ipc() -> Result<Option<String>, String> {
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    store.get_setting("vt_api_key")
}

#[tauri::command]
fn save_vt_api_key_ipc(api_key: String) -> Result<(), String> {
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    store.set_setting("vt_api_key", &api_key)
}

#[tauri::command]
fn pick_executable_ipc() -> Option<String> {
    pick_executable_file()
}

#[tauri::command]
fn pick_scan_target_ipc() -> Option<String> {
    pick_scan_target_file()
}

#[tauri::command]
async fn list_installed_apps_ipc() -> Vec<InstalledAppCandidate> {
    tauri::async_runtime::spawn_blocking(discover_installed_apps)
        .await
        .unwrap_or_default()
}

#[tauri::command]
fn list_sandbox_apps_ipc() -> Result<Vec<SandboxAppRule>, String> {
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    store.list_sandbox_apps()
}

#[tauri::command]
fn save_sandbox_app_ipc(input: SaveSandboxAppInput) -> Result<SavedSandboxAppResult, String> {
    if input.executable_path.trim().is_empty() {
        return Err("Select an application executable first.".to_string());
    }
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;

    let mut rule = SandboxAppRule {
        id: input.id,
        app_name: if input.app_name.trim().is_empty() {
            std::path::Path::new(&input.executable_path)
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "App".to_string())
        } else {
            input.app_name.trim().to_string()
        },
        executable_path: input.executable_path.trim().to_string(),
        preset: input.preset,
        allow_network: input.allow_network,
        allow_camera_mic: input.allow_camera_mic,
        allow_clipboard: input.allow_clipboard,
        allow_child_processes: input.allow_child_processes,
        memory_limit_mb: input.memory_limit_mb.max(64),
        time_limit_secs: input.time_limit_secs,
        shared_folder: input.shared_folder,
        wrapper_path: None,
        desktop_shortcut_path: None,
        ifeo_intercept_enabled: false,
        enabled: true,
    };

    create_sandbox_wrapper_and_shortcut(&mut rule, input.create_desktop_shortcut)?;
    let mut notes = vec![format!(
        "Wrapper created at {}",
        rule.wrapper_path.as_deref().unwrap_or("local state")
    )];

    if input.try_ifeo_intercept {
        match set_windows_ifeo_debugger(&rule.executable_path, &rule.id, true) {
            Ok(msg) => {
                rule.ifeo_intercept_enabled = true;
                notes.push(msg);
            }
            Err(err) => {
                notes.push(err);
            }
        }
    }

    store.upsert_sandbox_app(&rule)?;
    Ok(SavedSandboxAppResult {
        rule,
        status_note: notes.join(" "),
    })
}

#[tauri::command]
fn remove_sandbox_app_ipc(id: String) -> Result<(), String> {
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    if let Ok(rules) = store.list_sandbox_apps()
        && let Some(rule) = rules.into_iter().find(|r| r.id == id)
    {
        remove_sandbox_rule_artifacts(&rule);
    }
    store.remove_sandbox_app(&id)
}

#[tauri::command]
fn launch_sandbox_app_ipc(id: String) -> Result<u32, String> {
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    let rule = store
        .list_sandbox_apps()?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| "Always-sandbox rule not found.".to_string())?;
    launch_app_rule_detached(&rule)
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
fn quarantine_file_ipc(path: String, reason: String) -> Result<QuarantineRecord, String> {
    let target = vibeguard_platform::resolve::resolve_scan_target(std::path::Path::new(&path))?;
    if target.is_directory {
        return Err("Quarantine operates on individual files, not folders.".to_string());
    }
    let raw = std::fs::read(&target.resolved_path).map_err(|err| err.to_string())?;
    let sha256 = hash_file_sha256(&target.resolved_path)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let id = format!("q-{now_unix}-{}", &sha256[..8.min(sha256.len())]);
    let vault_dir = default_state_dir().join("quarantine");
    std::fs::create_dir_all(&vault_dir).map_err(|err| err.to_string())?;
    let vault_path = vault_dir.join(format!("{id}.vgvault"));
    std::fs::write(&vault_path, encode_quarantine_blob(&raw)).map_err(|err| err.to_string())?;
    std::fs::remove_file(&target.resolved_path).map_err(|err| {
        let _ = std::fs::remove_file(&vault_path);
        err.to_string()
    })?;

    let rec = QuarantineRecord {
        id,
        original_path: target.resolved_path.to_string_lossy().into_owned(),
        vault_path: vault_path.to_string_lossy().into_owned(),
        sha256,
        quarantined_at_unix: now_unix,
        reason,
    };
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    store.record_quarantine(&rec)?;
    Ok(rec)
}

#[tauri::command]
fn restore_quarantine_ipc(id: String) -> Result<String, String> {
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    let rec = store
        .list_quarantine()?
        .into_iter()
        .find(|q| q.id == id)
        .ok_or_else(|| "Quarantine item not found.".to_string())?;
    let encoded = std::fs::read(&rec.vault_path).map_err(|err| err.to_string())?;
    let decoded = decode_quarantine_blob(&encoded)?;
    let dest = std::path::Path::new(&rec.original_path);
    if let Some(parent) = dest.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(dest, &decoded).map_err(|err| err.to_string())?;
    let _ = std::fs::remove_file(&rec.vault_path);
    store.remove_quarantine(&id)?;
    Ok(rec.original_path)
}

#[tauri::command]
fn undo_all_ipc() -> Result<usize, String> {
    let db_path = default_state_dir().join("vibeguard.db");
    let store = PolicyStore::open(&db_path)?;
    if let Ok(net_ids) = store.list_active_rule_ids("network") {
        for id in net_ids {
            let _ = clear_network_block(&id);
        }
    }
    if let Ok(apps) = store.list_sandbox_apps() {
        for app in apps {
            remove_sandbox_rule_artifacts(&app);
            let _ = store.remove_sandbox_app(&app.id);
        }
    }
    let cleared = store.clear_all_rules()?;
    let _ = set_panic_lockdown(false);
    Ok(cleared)
}

fn run_desktop_self_test() -> ExitCode {
    let Ok(scanner) = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default()) else {
        return ExitCode::from(2);
    };
    let eicar = build_runtime_eicar();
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = try_dispatch_sandbox_cli(&args) {
        return ExitCode::from((code.clamp(0, 255)) as u8);
    }
    if args.iter().any(|arg| arg == "--self-test") {
        return run_desktop_self_test();
    }
    let builder = tauri::Builder::default().invoke_handler(tauri::generate_handler![
        scan_bytes_ipc,
        scan_path_ipc,
        scan_tree_ipc,
        get_capabilities_ipc,
        list_processes_ipc,
        preview_group_action_ipc,
        mutate_group_ipc,
        apply_network_block_ipc,
        clear_network_block_ipc,
        list_network_rules_ipc,
        set_panic_lockdown_ipc,
        get_admin_snapshot_ipc,
        get_sandbox_info_ipc,
        launch_sandboxed_ipc,
        get_extras_snapshot_ipc,
        quarantine_file_ipc,
        restore_quarantine_ipc,
        undo_all_ipc,
        check_virustotal_ipc,
        get_vt_api_key_ipc,
        save_vt_api_key_ipc,
        pick_executable_ipc,
        pick_scan_target_ipc,
        list_installed_apps_ipc,
        list_sandbox_apps_ipc,
        save_sandbox_app_ipc,
        remove_sandbox_app_ipc,
        launch_sandbox_app_ipc
    ]);
    if builder.run(tauri::generate_context!()).is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
