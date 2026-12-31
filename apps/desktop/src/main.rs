#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use vibeguard_core::Scanner;
use vibeguard_core::types::{EngineProfile, ScanLimits, ScanReport, ScanToolConfig, Verdict, VirtualEntry};
use vibeguard_platform::admin_ctrl::{
    AdminHolderEntry, current_elevation_status, discover_admin_holders, grant_admin_privilege,
    grant_admin_privilege_batch, list_startup_entries, restore_admin_privilege,
    revoke_admin_privilege, running_elevation_remediation,
};
use vibeguard_platform::elevation::{
    is_admin_session_active, lock_admin_session, open_external_url, relaunch_self_elevated,
    try_dispatch_privileged_op, unlock_admin_session,
};
use vibeguard_platform::external_tools::{ExternalToolAvailability, detect_external_tools};
use vibeguard_platform::network::{
    SystemFirewallRule, apply_network_block, apply_network_block_batch,
    apply_temporary_allow_batch, apply_temporary_allow_for_app, batch_mutate_os_firewall_rules,
    clear_network_block, discover_system_firewall_rules, remove_os_firewall_rule,
    restore_disabled_block_rules, set_os_firewall_rule_enabled, set_panic_lockdown,
};
use vibeguard_platform::process_ctrl::{
    GroupActionPreview, ProcessTreeNode, build_process_tree, mutate_process_group,
    preview_group_action,
};
use vibeguard_platform::resolve::{
    resolve_target_executable_string, scan_disk_target_with_config, scan_url_with_config,
};
use vibeguard_platform::sandbox::{
    InstalledAppCandidate, IsolationStrength, SandboxPolicy, create_sandbox_wrapper_and_shortcut,
    current_isolation_strength, discover_installed_apps, launch_app_rule_detached, launch_sandboxed,
    pick_executable_file, pick_scan_target_file, remove_sandbox_rule_artifacts, save_report_file,
    set_windows_ifeo_batch, set_windows_ifeo_debugger, try_dispatch_sandbox_cli,
};
use vibeguard_platform::virustotal::{
    VirusTotalReview, VirusTotalSubmission, VirusTotalUploadInput, lookup_virustotal_hash,
    lookup_virustotal_url, submit_virustotal_file,
};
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
    is_app_elevated: bool,
    session_unlocked: bool,
    holders: Vec<AdminHolderEntry>,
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

#[derive(Serialize)]
struct SavedSandboxAppResult {
    rule: SandboxAppRule,
    status_note: String,
}

#[derive(serde::Deserialize)]
struct SaveSandboxAppInput {
    id: String,
    #[serde(default)]
    group_name: String,
    app_name: String,
    executable_path: String,
    preset: String,
    allow_network: bool,
    allow_camera_mic: bool,
    allow_clipboard: bool,
    allow_child_processes: bool,
    #[serde(default)]
    allow_devices: bool,
    memory_limit_mb: u64,
    time_limit_secs: Option<u64>,
    shared_folder: Option<String>,
    create_desktop_shortcut: bool,
    try_ifeo_intercept: bool,
}

#[derive(serde::Deserialize)]
struct SandboxTargetEntry {
    app_name: String,
    executable_path: String,
}

#[derive(serde::Deserialize)]
struct SaveSandboxGroupInput {
    group_name: String,
    targets: Vec<SandboxTargetEntry>,
    preset: String,
    allow_network: bool,
    allow_camera_mic: bool,
    allow_clipboard: bool,
    allow_child_processes: bool,
    allow_devices: bool,
    memory_limit_mb: u64,
    time_limit_secs: Option<u64>,
    shared_folder: Option<String>,
    create_desktop_shortcut: bool,
    try_ifeo_intercept: bool,
}

#[derive(serde::Deserialize)]
struct BatchAdminRevokeItem {
    kind: String,
    scope: String,
    target: String,
    pid: Option<u32>,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn open_policy_store() -> Result<PolicyStore, String> {
    PolicyStore::open(&default_state_dir().join("vibeguard.db"))
}

fn resolve_saved_vt_key(api_key: Option<String>) -> Option<String> {
    api_key
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .or_else(|| {
            open_policy_store()
                .ok()
                .and_then(|s| s.get_setting("vt_api_key").ok().flatten())
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty())
        })
        .or_else(|| {
            std::env::var("VIBEGUARD_VT_API_KEY")
                .or_else(|_| std::env::var("VT_API_KEY"))
                .ok()
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty())
        })
}

#[tauri::command]
fn scan_bytes_ipc(
    name: String,
    bytes: Vec<u8>,
    path_hint: Option<String>,
    config: Option<ScanToolConfig>,
) -> Result<ScanReport, String> {
    let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default())?;
    let origin = path_hint
        .as_deref()
        .and_then(|raw| read_download_origin(std::path::Path::new(raw)));
    Ok(scanner.scan_bytes_with_config(&name, &bytes, origin, &[], &config.unwrap_or_default()))
}

#[tauri::command]
async fn scan_path_ipc(path: String, config: Option<ScanToolConfig>) -> Result<ScanReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default())?;
        scan_disk_target_with_config(&scanner, std::path::Path::new(&path), &config.unwrap_or_default())
    })
    .await
    .map_err(|err| format!("Scan task aborted: {err}"))?
}

#[tauri::command]
async fn scan_url_ipc(url: String, config: Option<ScanToolConfig>) -> Result<ScanReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default())?;
        scan_url_with_config(&scanner, &url, &config.unwrap_or_default())
    })
    .await
    .map_err(|err| format!("URL scan task aborted: {err}"))?
}

#[tauri::command]
fn scan_tree_ipc(
    root_name: String,
    entries: Vec<JsVirtualFile>,
    config: Option<ScanToolConfig>,
) -> Result<ScanReport, String> {
    let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default())?;
    let converted: Vec<VirtualEntry> = entries
        .into_iter()
        .map(|item| VirtualEntry {
            path: item.path,
            data: item.data,
        })
        .collect();
    Ok(scanner.scan_virtual_tree_with_config(
        &root_name,
        &converted,
        None,
        &config.unwrap_or_default(),
    ))
}

#[tauri::command]
async fn get_external_tools_ipc() -> Vec<ExternalToolAvailability> {
    tauri::async_runtime::spawn_blocking(detect_external_tools)
        .await
        .unwrap_or_default()
}

#[tauri::command]
fn open_external_url_ipc(url: String) -> Result<(), String> {
    open_external_url(&url)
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
async fn apply_network_block_ipc(
    rule_id: String,
    app_path: String,
    medium: NetworkMedium,
    duration_secs: Option<u64>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let resolved_path = resolve_target_executable_string(&app_path);
        let msg = apply_network_block(&rule_id, &resolved_path, medium)?;
        let expires_at_unix = duration_secs.map(|secs| now_unix_secs().saturating_add(secs as i64));
        let store = open_policy_store()?;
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
                if let Ok(bg_store) = open_policy_store()
                    && let Ok(rules) = bg_store.list_rules_by_kind("network")
                    && let Some(mut item) = rules.into_iter().find(|r| r.id == rule_clone)
                {
                    item.active = false;
                    let _ = bg_store.upsert_rule(&item);
                }
            });
        }
        Ok(msg)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn apply_temp_allow_ipc(
    rule_id: String,
    app_path: String,
    duration_secs: Option<u64>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let resolved_path = resolve_target_executable_string(&app_path);
        let disabled_rules = apply_temporary_allow_for_app(&resolved_path)?;
        let encoded_rules = serde_json::to_string(&disabled_rules).unwrap_or_default();
        let expires_at_unix = duration_secs.map(|secs| now_unix_secs().saturating_add(secs as i64));
        let store = open_policy_store()?;
        store.upsert_rule(&TimedRuleRecord {
            id: rule_id.clone(),
            kind: "network_temp_allow".to_string(),
            target: resolved_path.clone(),
            action: "allow".to_string(),
            medium: NetworkMedium::All,
            expires_at_unix,
            active: true,
            note: encoded_rules.clone(),
        })?;

        if let Some(secs) = duration_secs {
            let id_clone = rule_id;
            let rules_clone = disabled_rules.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                let _ = restore_disabled_block_rules(&rules_clone);
                if let Ok(bg_store) = open_policy_store()
                    && let Ok(rules) = bg_store.list_rules_by_kind("network_temp_allow")
                    && let Some(mut item) = rules.into_iter().find(|r| r.id == id_clone)
                {
                    item.active = false;
                    let _ = bg_store.upsert_rule(&item);
                }
            });
        }

        Ok(format!(
            "Temporarily paused {} block rule(s) for {}.",
            disabled_rules.len(),
            resolved_path
        ))
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn list_network_rules_ipc() -> Result<Vec<SystemFirewallRule>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let store = open_policy_store()?;
        let now = now_unix_secs();

        if let Ok((_, expired_net)) = store.reconcile_rules(now) {
            for exp in expired_net {
                if exp.kind == "network_temp_allow"
                    && let Ok(rule_names) = serde_json::from_str::<Vec<String>>(&exp.note)
                {
                    let _ = restore_disabled_block_rules(&rule_names);
                } else if exp.kind == "network" {
                    let _ = clear_network_block(&exp.id);
                }
            }
        }

        let db_net = store.list_rules_by_kind("network").unwrap_or_default();
        let db_allows = store
            .list_rules_by_kind("network_temp_allow")
            .unwrap_or_default();

        let mut timed_by_id: HashMap<String, TimedRuleRecord> = HashMap::new();
        for item in &db_net {
            timed_by_id.insert(item.id.clone(), item.clone());
        }

        let mut merged = discover_system_firewall_rules();
        for rule in &mut merged {
            if let Some(timed) = timed_by_id.get(&rule.id) {
                rule.expires_at_unix = timed.expires_at_unix;
                rule.temporary_kind = Some(if timed.expires_at_unix.is_some() {
                    "temporary_block".to_string()
                } else {
                    "persistent".to_string()
                });
            }
        }

        for allow_rec in db_allows.into_iter().filter(|r| r.active) {
            merged.insert(
                0,
                SystemFirewallRule {
                    id: allow_rec.id.clone(),
                    rule_name: allow_rec.id,
                    display_name: "Temporary Allow Override".to_string(),
                    direction: "outbound".to_string(),
                    action: "allow".to_string(),
                    enabled: true,
                    program: Some(allow_rec.target),
                    profile: "all".to_string(),
                    source: "vibeguard".to_string(),
                    expires_at_unix: allow_rec.expires_at_unix,
                    temporary_kind: Some("temporary_allow".to_string()),
                },
            );
        }

        Ok(merged)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn toggle_os_firewall_rule_ipc(rule_name: String, enable: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || set_os_firewall_rule_enabled(&rule_name, enable))
        .await
        .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn remove_os_firewall_rule_ipc(rule_name: String, policy_id: Option<String>) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let store = open_policy_store().ok();
        if let Some(ref st) = store
            && let Ok(allows) = st.list_rules_by_kind("network_temp_allow")
            && let Some(mut item) = allows.into_iter().find(|r| r.id == rule_name && r.active)
        {
            if let Ok(names) = serde_json::from_str::<Vec<String>>(&item.note) {
                let _ = restore_disabled_block_rules(&names);
            }
            item.active = false;
            let _ = st.upsert_rule(&item);
            return Ok("Ended temporary allow and restored previous firewall blocks.".to_string());
        }

        let msg = remove_os_firewall_rule(&rule_name)?;
        if let Some(st) = store {
            let clean_id = policy_id.unwrap_or_else(|| {
                rule_name
                    .strip_prefix("VibeGuard_")
                    .unwrap_or(&rule_name)
                    .to_string()
            });
            let _ = st.upsert_rule(&TimedRuleRecord {
                id: clean_id,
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
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn clear_network_block_ipc(rule_id: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let msg = clear_network_block(&rule_id)?;
        if let Ok(store) = open_policy_store() {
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
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn set_panic_lockdown_ipc(enable: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || set_panic_lockdown(enable))
        .await
        .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn check_virustotal_ipc(sha256: String, api_key: Option<String>) -> VirusTotalReview {
    tauri::async_runtime::spawn_blocking(move || {
        let resolved_key = resolve_saved_vt_key(api_key);
        lookup_virustotal_hash(&sha256, resolved_key.as_deref())
    })
    .await
    .unwrap_or_else(|_| lookup_virustotal_hash("", None))
}

#[tauri::command]
async fn check_virustotal_url_ipc(
    url: String,
    api_key: Option<String>,
    submit_if_missing: bool,
) -> VirusTotalReview {
    tauri::async_runtime::spawn_blocking(move || {
        let resolved_key = resolve_saved_vt_key(api_key);
        lookup_virustotal_url(&url, resolved_key.as_deref(), submit_if_missing)
    })
    .await
    .unwrap_or_else(|_| lookup_virustotal_url("", None, false))
}

#[tauri::command]
async fn submit_virustotal_file_ipc(
    input: VirusTotalUploadInput,
    api_key: Option<String>,
) -> Result<VirusTotalSubmission, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let key = resolve_saved_vt_key(api_key).unwrap_or_default();
        submit_virustotal_file(input, &key)
    })
    .await
    .map_err(|err| format!("VirusTotal upload task aborted: {err}"))?
}

#[tauri::command]
fn get_vt_api_key_ipc() -> Result<Option<String>, String> {
    open_policy_store()?.get_setting("vt_api_key")
}

#[tauri::command]
fn save_vt_api_key_ipc(api_key: String) -> Result<(), String> {
    open_policy_store()?.set_setting("vt_api_key", &api_key)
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
fn save_report_ipc(
    filename: String,
    content: String,
    format_kind: String,
) -> Result<Option<String>, String> {
    save_report_file(&filename, &content, &format_kind)
}

#[tauri::command]
async fn list_installed_apps_ipc() -> Vec<InstalledAppCandidate> {
    tauri::async_runtime::spawn_blocking(discover_installed_apps)
        .await
        .unwrap_or_default()
}

#[tauri::command]
fn list_sandbox_apps_ipc() -> Result<Vec<SandboxAppRule>, String> {
    open_policy_store()?.list_sandbox_apps()
}

#[tauri::command]
fn save_sandbox_app_ipc(input: SaveSandboxAppInput) -> Result<SavedSandboxAppResult, String> {
    if input.executable_path.trim().is_empty() {
        return Err("Select an application executable first.".to_string());
    }
    let store = open_policy_store()?;

    let fallback_name = std::path::Path::new(&input.executable_path)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "App".to_string());
    let app_name = if input.app_name.trim().is_empty() {
        fallback_name
    } else {
        input.app_name.trim().to_string()
    };

    let mut rule = SandboxAppRule {
        id: input.id,
        group_name: if input.group_name.trim().is_empty() {
            app_name.clone()
        } else {
            input.group_name.trim().to_string()
        },
        app_name,
        executable_path: input.executable_path.trim().to_string(),
        preset: input.preset,
        allow_network: input.allow_network,
        allow_camera_mic: input.allow_camera_mic,
        allow_clipboard: input.allow_clipboard,
        allow_child_processes: input.allow_child_processes,
        allow_devices: input.allow_devices,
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
        "Wrapper ready for {}",
        rule.app_name
    )];

    if input.try_ifeo_intercept {
        match set_windows_ifeo_debugger(&rule.executable_path, &rule.id, true) {
            Ok(msg) => {
                rule.ifeo_intercept_enabled = true;
                notes.push(msg);
            }
            Err(err) => notes.push(err),
        }
    }

    store.upsert_sandbox_app(&rule)?;
    Ok(SavedSandboxAppResult {
        rule,
        status_note: notes.join(" "),
    })
}

#[tauri::command]
async fn save_sandbox_group_ipc(input: SaveSandboxGroupInput) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if input.targets.is_empty() {
            return Err("Add at least one program to this sandbox rule.".to_string());
        }
        let store = open_policy_store()?;
        let base_ts = now_unix_secs();
        let group_label = if input.group_name.trim().is_empty() {
            "Sandbox Rule Group".to_string()
        } else {
            input.group_name.trim().to_string()
        };

        let mut created_rules = Vec::with_capacity(input.targets.len());
        let mut ifeo_pairs = Vec::new();
        for (idx, item) in input.targets.into_iter().enumerate() {
            let exe = resolve_target_executable_string(&item.executable_path);
            if exe.trim().is_empty() {
                continue;
            }
            let app_name = if item.app_name.trim().is_empty() {
                std::path::Path::new(&exe)
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| format!("App{}", idx + 1))
            } else {
                item.app_name.trim().to_string()
            };
            let id = format!("sbx-{base_ts}-{idx}");
            let mut rule = SandboxAppRule {
                id: id.clone(),
                group_name: group_label.clone(),
                app_name,
                executable_path: exe.clone(),
                preset: input.preset.clone(),
                allow_network: input.allow_network,
                allow_camera_mic: input.allow_camera_mic,
                allow_clipboard: input.allow_clipboard,
                allow_child_processes: input.allow_child_processes,
                allow_devices: input.allow_devices,
                memory_limit_mb: input.memory_limit_mb.max(64),
                time_limit_secs: input.time_limit_secs,
                shared_folder: input.shared_folder.clone(),
                wrapper_path: None,
                desktop_shortcut_path: None,
                ifeo_intercept_enabled: false,
                enabled: true,
            };
            create_sandbox_wrapper_and_shortcut(&mut rule, input.create_desktop_shortcut)?;
            if input.try_ifeo_intercept {
                ifeo_pairs.push((exe, id));
            }
            created_rules.push(rule);
        }

        let mut note = format!(
            "Saved sandbox rule '{group_label}' for {} program(s).",
            created_rules.len()
        );
        if input.try_ifeo_intercept && !ifeo_pairs.is_empty() {
            match set_windows_ifeo_batch(&ifeo_pairs, true) {
                Ok(msg) => {
                    for rule in &mut created_rules {
                        rule.ifeo_intercept_enabled = true;
                    }
                    note = format!("{note} {msg}");
                }
                Err(err) => {
                    note = format!("{note} Note: Permanent native-EXE intercept skipped ({err}).");
                }
            }
        }
        for rule in &created_rules {
            store.upsert_sandbox_app(rule)?;
        }
        Ok(note)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
fn remove_sandbox_app_ipc(id: String) -> Result<(), String> {
    let store = open_policy_store()?;
    if let Ok(rules) = store.list_sandbox_apps()
        && let Some(rule) = rules.into_iter().find(|r| r.id == id)
    {
        remove_sandbox_rule_artifacts(&rule);
    }
    store.remove_sandbox_app(&id)
}

#[tauri::command]
fn launch_sandbox_app_ipc(id: String) -> Result<u32, String> {
    let store = open_policy_store()?;
    let rule = store
        .list_sandbox_apps()?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| "Always-sandbox rule not found.".to_string())?;
    launch_app_rule_detached(&rule)
}

#[tauri::command]
async fn get_admin_snapshot_ipc() -> AdminSnapshot {
    tauri::async_runtime::spawn_blocking(|| {
        let processes = list_processes();
        let mut holders = discover_admin_holders(&processes);
        let startup = list_startup_entries();

        if let Ok(store) = open_policy_store() {
            let now = now_unix_secs();
            for rule_kind in ["admin_revoke", "admin_grant"] {
                if let Ok(records) = store.list_rules_by_kind(rule_kind) {
                    for mut rec in records {
                        if !rec.active {
                            continue;
                        }
                        if let Some(exp) = rec.expires_at_unix
                            && exp <= now
                        {
                            let parts: Vec<&str> = rec.note.split('|').collect();
                            if parts.len() >= 2 {
                                if rule_kind == "admin_revoke" {
                                    let _ = restore_admin_privilege(parts[0], parts[1], &rec.target);
                                } else {
                                    let _ = revoke_admin_privilege("elevation_layer", "HKCU", &rec.target, None);
                                }
                            }
                            rec.active = false;
                            let _ = store.upsert_rule(&rec);
                            continue;
                        }
                        holders.insert(
                            0,
                            AdminHolderEntry {
                                id: rec.id.clone(),
                                name: std::path::Path::new(&rec.target)
                                    .file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_else(|| rec.target.clone()),
                                kind: rule_kind.to_string(),
                                executable_path: Some(rec.target.clone()),
                                pid: None,
                                scope: if rule_kind == "admin_grant" {
                                    "Temporary Admin Grant".to_string()
                                } else {
                                    "Temporarily Revoked Admin".to_string()
                                },
                                detail: rec.note.clone(),
                                is_critical: false,
                                can_revoke: rule_kind == "admin_grant",
                                can_temp_grant: false,
                                expires_at_unix: rec.expires_at_unix,
                                active_override: Some(rule_kind.to_string()),
                            },
                        );
                    }
                }
            }
        }

        let sample_pid = processes.iter().find(|p| p.is_elevated).map(|p| p.pid).unwrap_or(0);
        AdminSnapshot {
            is_app_elevated: current_elevation_status(),
            session_unlocked: is_admin_session_active(),
            holders,
            startup,
            remediation_note: running_elevation_remediation(sample_pid),
        }
    })
    .await
    .unwrap_or_else(|_| AdminSnapshot {
        is_app_elevated: current_elevation_status(),
        session_unlocked: is_admin_session_active(),
        holders: Vec::new(),
        startup: Vec::new(),
        remediation_note: running_elevation_remediation(0),
    })
}

#[tauri::command]
async fn revoke_admin_holder_ipc(
    kind: String,
    scope: String,
    target: String,
    pid: Option<u32>,
    duration_secs: Option<u64>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let msg = revoke_admin_privilege(&kind, &scope, &target, pid)?;
        if let Some(secs) = duration_secs
            && matches!(kind.as_str(), "elevation_layer" | "scheduled_task")
        {
            let rule_id = format!("adm-rev-{}", now_unix_secs());
            let store = open_policy_store()?;
            store.upsert_rule(&TimedRuleRecord {
                id: rule_id.clone(),
                kind: "admin_revoke".to_string(),
                target: target.clone(),
                action: "revoke".to_string(),
                medium: NetworkMedium::All,
                expires_at_unix: Some(now_unix_secs().saturating_add(secs as i64)),
                active: true,
                note: format!("{kind}|{scope}"),
            })?;
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                let _ = restore_admin_privilege(&kind, &scope, &target);
                if let Ok(bg_store) = open_policy_store()
                    && let Ok(rules) = bg_store.list_rules_by_kind("admin_revoke")
                    && let Some(mut item) = rules.into_iter().find(|r| r.id == rule_id)
                {
                    item.active = false;
                    let _ = bg_store.upsert_rule(&item);
                }
            });
            return Ok(format!("{msg} Auto-restores after {secs}s."));
        }
        Ok(msg)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn restore_admin_holder_ipc(
    override_id: String,
    kind: String,
    scope: String,
    target: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let msg = if kind == "admin_grant" {
            revoke_admin_privilege("elevation_layer", "HKCU", &target, None)?
        } else {
            let parts: Vec<&str> = scope.split('|').collect();
            let real_kind = parts.first().copied().unwrap_or("elevation_layer");
            let real_scope = parts.get(1).copied().unwrap_or("HKCU");
            restore_admin_privilege(real_kind, real_scope, &target)?
        };
        if let Ok(store) = open_policy_store() {
            for k in ["admin_revoke", "admin_grant"] {
                if let Ok(items) = store.list_rules_by_kind(k)
                    && let Some(mut item) = items.into_iter().find(|r| r.id == override_id)
                {
                    item.active = false;
                    let _ = store.upsert_rule(&item);
                }
            }
        }
        Ok(msg)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn grant_admin_temp_ipc(
    exe_path: String,
    duration_secs: Option<u64>,
    launch_now: bool,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let resolved = resolve_target_executable_string(&exe_path);
        let msg = grant_admin_privilege(&resolved, launch_now)?;
        let rule_id = format!("adm-grant-{}", now_unix_secs());
        let store = open_policy_store()?;
        store.upsert_rule(&TimedRuleRecord {
            id: rule_id.clone(),
            kind: "admin_grant".to_string(),
            target: resolved.clone(),
            action: "grant".to_string(),
            medium: NetworkMedium::All,
            expires_at_unix: duration_secs.map(|s| now_unix_secs().saturating_add(s as i64)),
            active: true,
            note: "elevation_layer|HKCU".to_string(),
        })?;
        if let Some(secs) = duration_secs {
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                let _ = revoke_admin_privilege("elevation_layer", "HKCU", &resolved, None);
                if let Ok(bg_store) = open_policy_store()
                    && let Ok(rules) = bg_store.list_rules_by_kind("admin_grant")
                    && let Some(mut item) = rules.into_iter().find(|r| r.id == rule_id)
                {
                    item.active = false;
                    let _ = bg_store.upsert_rule(&item);
                }
            });
        }
        Ok(msg)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
fn get_admin_session_status_ipc() -> bool {
    is_admin_session_active()
}

#[tauri::command]
async fn unlock_admin_session_ipc() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(unlock_admin_session)
        .await
        .map_err(|err| err.to_string())?
}

#[tauri::command]
fn lock_admin_session_ipc() {
    lock_admin_session();
}

#[tauri::command]
async fn apply_network_block_batch_ipc(
    app_paths: Vec<String>,
    medium: NetworkMedium,
    duration_secs: Option<u64>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if app_paths.is_empty() {
            return Err("Select at least one program first.".to_string());
        }
        let now = now_unix_secs();
        let mut entries = Vec::with_capacity(app_paths.len());
        for (idx, path) in app_paths.iter().enumerate() {
            let resolved = resolve_target_executable_string(path);
            let rule_id = format!("rule-{now}-{idx}");
            entries.push((rule_id, resolved, medium));
        }
        let msg = apply_network_block_batch(&entries)?;
        let expires_at_unix = duration_secs.map(|s| now_unix_secs().saturating_add(s as i64));
        let store = open_policy_store()?;
        let mut rule_ids = Vec::new();
        for (rule_id, resolved, med) in &entries {
            store.upsert_rule(&TimedRuleRecord {
                id: rule_id.clone(),
                kind: "network".to_string(),
                target: resolved.clone(),
                action: "block".to_string(),
                medium: *med,
                expires_at_unix,
                active: true,
                note: msg.clone(),
            })?;
            rule_ids.push(rule_id.clone());
        }
        if let Some(secs) = duration_secs {
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                for rid in rule_ids {
                    let _ = clear_network_block(&rid);
                    if let Ok(bg_store) = open_policy_store()
                        && let Ok(rules) = bg_store.list_rules_by_kind("network")
                        && let Some(mut item) = rules.into_iter().find(|r| r.id == rid)
                    {
                        item.active = false;
                        let _ = bg_store.upsert_rule(&item);
                    }
                }
            });
        }
        Ok(msg)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn apply_temp_allow_batch_ipc(
    app_paths: Vec<String>,
    duration_secs: Option<u64>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if app_paths.is_empty() {
            return Err("Select at least one program first.".to_string());
        }
        let paused = apply_temporary_allow_batch(&app_paths)?;
        if paused.is_empty() {
            return Err("None of the selected apps had active Windows Firewall block rules to pause.".to_string());
        }
        let store = open_policy_store()?;
        let now = now_unix_secs();
        let expires_at_unix = duration_secs.map(|s| now.saturating_add(s as i64));
        let mut scheduled = Vec::new();
        for (idx, (target, rule_names)) in paused.iter().enumerate() {
            let rule_id = format!("allow-{now}-{idx}");
            let encoded = serde_json::to_string(rule_names).unwrap_or_default();
            store.upsert_rule(&TimedRuleRecord {
                id: rule_id.clone(),
                kind: "network_temp_allow".to_string(),
                target: target.clone(),
                action: "allow".to_string(),
                medium: NetworkMedium::All,
                expires_at_unix,
                active: true,
                note: encoded,
            })?;
            scheduled.push((rule_id, rule_names.clone()));
        }
        if let Some(secs) = duration_secs {
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                for (rid, names) in scheduled {
                    let _ = restore_disabled_block_rules(&names);
                    if let Ok(bg_store) = open_policy_store()
                        && let Ok(rules) = bg_store.list_rules_by_kind("network_temp_allow")
                        && let Some(mut item) = rules.into_iter().find(|r| r.id == rid)
                    {
                        item.active = false;
                        let _ = bg_store.upsert_rule(&item);
                    }
                }
            });
        }
        Ok(format!(
            "Temporarily allowed {} blocked program(s).",
            paused.len()
        ))
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn batch_mutate_os_firewall_rules_ipc(
    rule_names: Vec<String>,
    mode: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || batch_mutate_os_firewall_rules(&rule_names, &mode))
        .await
        .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn revoke_admin_batch_ipc(
    items: Vec<BatchAdminRevokeItem>,
    duration_secs: Option<u64>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if items.is_empty() {
            return Err("Select at least one admin item first.".to_string());
        }
        let store = open_policy_store()?;
        let now = now_unix_secs();
        let mut count = 0usize;
        for (idx, item) in items.iter().enumerate() {
            if revoke_admin_privilege(&item.kind, &item.scope, &item.target, item.pid).is_ok() {
                count += 1;
                if let Some(secs) = duration_secs
                    && matches!(item.kind.as_str(), "elevation_layer" | "scheduled_task")
                {
                    let rid = format!("adm-rev-{now}-{idx}");
                    let _ = store.upsert_rule(&TimedRuleRecord {
                        id: rid.clone(),
                        kind: "admin_revoke".to_string(),
                        target: item.target.clone(),
                        action: "revoke".to_string(),
                        medium: NetworkMedium::All,
                        expires_at_unix: Some(now.saturating_add(secs as i64)),
                        active: true,
                        note: format!("{}|{}", item.kind, item.scope),
                    });
                    let kind_c = item.kind.clone();
                    let scope_c = item.scope.clone();
                    let target_c = item.target.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_secs(secs));
                        let _ = restore_admin_privilege(&kind_c, &scope_c, &target_c);
                        if let Ok(bg_store) = open_policy_store()
                            && let Ok(rules) = bg_store.list_rules_by_kind("admin_revoke")
                            && let Some(mut rec) = rules.into_iter().find(|r| r.id == rid)
                        {
                            rec.active = false;
                            let _ = bg_store.upsert_rule(&rec);
                        }
                    });
                }
            }
        }
        Ok(format!("Updated admin rights on {count} item(s)."))
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn grant_admin_batch_ipc(
    exe_paths: Vec<String>,
    duration_secs: Option<u64>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if exe_paths.is_empty() {
            return Err("Select at least one program first.".to_string());
        }
        let resolved_paths: Vec<String> = exe_paths
            .iter()
            .map(|p| resolve_target_executable_string(p))
            .filter(|p| !p.trim().is_empty())
            .collect();
        let msg = grant_admin_privilege_batch(&resolved_paths)?;
        let store = open_policy_store()?;
        let now = now_unix_secs();
        let mut scheduled = Vec::new();
        for (idx, exe) in resolved_paths.iter().enumerate() {
            let rid = format!("adm-grant-{now}-{idx}");
            store.upsert_rule(&TimedRuleRecord {
                id: rid.clone(),
                kind: "admin_grant".to_string(),
                target: exe.clone(),
                action: "grant".to_string(),
                medium: NetworkMedium::All,
                expires_at_unix: duration_secs.map(|s| now.saturating_add(s as i64)),
                active: true,
                note: "elevation_layer|HKCU".to_string(),
            })?;
            scheduled.push((rid, exe.clone()));
        }
        if let Some(secs) = duration_secs {
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                for (rid, exe) in scheduled {
                    let _ = revoke_admin_privilege("elevation_layer", "HKCU", &exe, None);
                    if let Ok(bg_store) = open_policy_store()
                        && let Ok(rules) = bg_store.list_rules_by_kind("admin_grant")
                        && let Some(mut rec) = rules.into_iter().find(|r| r.id == rid)
                    {
                        rec.active = false;
                        let _ = bg_store.upsert_rule(&rec);
                    }
                }
            });
        }
        Ok(msg)
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
async fn apply_combined_app_access_ipc(
    app_paths: Vec<String>,
    network_action: String,
    medium: NetworkMedium,
    admin_action: String,
    duration_secs: Option<u64>,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if app_paths.is_empty() {
            return Err("Select at least one program first.".to_string());
        }
        let resolved: Vec<String> = app_paths
            .iter()
            .map(|p| resolve_target_executable_string(p))
            .filter(|p| !p.trim().is_empty())
            .collect();
        let mut notes = Vec::new();
        let now = now_unix_secs();
        let store = open_policy_store()?;

        if network_action == "block" {
            let entries: Vec<(String, String, NetworkMedium)> = resolved
                .iter()
                .enumerate()
                .map(|(i, p)| (format!("comb-{now}-{i}"), p.clone(), medium))
                .collect();
            notes.push(apply_network_block_batch(&entries)?);
            let mut rids = Vec::new();
            for (rid, target, med) in entries {
                let _ = store.upsert_rule(&TimedRuleRecord {
                    id: rid.clone(),
                    kind: "network".to_string(),
                    target,
                    action: "block".to_string(),
                    medium: med,
                    expires_at_unix: duration_secs.map(|s| now.saturating_add(s as i64)),
                    active: true,
                    note: "Combined rule".to_string(),
                });
                rids.push(rid);
            }
            if let Some(secs) = duration_secs {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(secs));
                    for rid in rids {
                        let _ = clear_network_block(&rid);
                    }
                });
            }
        } else if network_action == "allow" {
            let paused = apply_temporary_allow_batch(&resolved)?;
            if !paused.is_empty() {
                let mut scheduled = Vec::new();
                for (i, (target, names)) in paused.into_iter().enumerate() {
                    let rid = format!("comb-allow-{now}-{i}");
                    let _ = store.upsert_rule(&TimedRuleRecord {
                        id: rid.clone(),
                        kind: "network_temp_allow".to_string(),
                        target,
                        action: "allow".to_string(),
                        medium: NetworkMedium::All,
                        expires_at_unix: duration_secs.map(|s| now.saturating_add(s as i64)),
                        active: true,
                        note: serde_json::to_string(&names).unwrap_or_default(),
                    });
                    scheduled.push(names);
                }
                notes.push(format!("Temporarily allowed {} blocked app(s).", scheduled.len()));
                if let Some(secs) = duration_secs {
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_secs(secs));
                        for names in scheduled {
                            let _ = restore_disabled_block_rules(&names);
                        }
                    });
                }
            } else {
                notes.push("No active firewall blocks needed pausing for selected apps.".to_string());
            }
        }

        if admin_action == "grant" {
            notes.push(grant_admin_privilege_batch(&resolved)?);
            let mut scheduled = Vec::new();
            for (i, exe) in resolved.iter().enumerate() {
                let rid = format!("comb-ag-{now}-{i}");
                let _ = store.upsert_rule(&TimedRuleRecord {
                    id: rid.clone(),
                    kind: "admin_grant".to_string(),
                    target: exe.clone(),
                    action: "grant".to_string(),
                    medium: NetworkMedium::All,
                    expires_at_unix: duration_secs.map(|s| now.saturating_add(s as i64)),
                    active: true,
                    note: "elevation_layer|HKCU".to_string(),
                });
                scheduled.push(exe.clone());
            }
            if let Some(secs) = duration_secs {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(secs));
                    for exe in scheduled {
                        let _ = revoke_admin_privilege("elevation_layer", "HKCU", &exe, None);
                    }
                });
            }
        } else if admin_action == "revoke" {
            for exe in &resolved {
                let _ = revoke_admin_privilege("elevation_layer", "HKCU", exe, None);
            }
            notes.push(format!("Revoked Always-Admin flag on {} program(s).", resolved.len()));
        }

        Ok(notes.join(" "))
    })
    .await
    .map_err(|err| err.to_string())?
}

#[tauri::command]
fn request_app_elevation_ipc() -> Result<(), String> {
    relaunch_self_elevated()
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
#[allow(clippy::too_many_arguments)]
fn launch_sandboxed_ipc(
    executable: String,
    args: Vec<String>,
    preset: SandboxPreset,
    allow_network: bool,
    allow_camera_mic: Option<bool>,
    allow_clipboard: Option<bool>,
    allow_child_processes: Option<bool>,
    allow_devices: Option<bool>,
    memory_limit_mb: Option<u64>,
    time_limit_secs: Option<u64>,
    shared_folder: Option<String>,
) -> Result<u32, String> {
    let mut policy = SandboxPolicy::from_preset(preset);
    policy.allow_network = allow_network;
    if let Some(v) = allow_camera_mic {
        policy.allow_camera_mic = v;
    }
    if let Some(v) = allow_clipboard {
        policy.allow_clipboard = v;
    }
    if let Some(v) = allow_child_processes {
        policy.allow_child_processes = v;
    }
    if let Some(v) = allow_devices {
        policy.allow_devices = v;
    }
    if let Some(mb) = memory_limit_mb {
        policy.memory_limit_mb = mb.max(64);
    }
    if let Some(secs) = time_limit_secs {
        policy.time_limit_secs = if secs == 0 { None } else { Some(secs) };
    }
    if let Some(folder) = shared_folder
        && !folder.trim().is_empty()
    {
        policy.shared_folder = Some(folder);
    }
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
    let store = open_policy_store()?;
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
    let now_unix = now_unix_secs();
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
    let store = open_policy_store()?;
    store.record_quarantine(&rec)?;
    Ok(rec)
}

#[tauri::command]
fn restore_quarantine_ipc(id: String) -> Result<String, String> {
    let store = open_policy_store()?;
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
    let store = open_policy_store()?;
    if let Ok(net_ids) = store.list_active_rule_ids("network") {
        for id in net_ids {
            let _ = clear_network_block(&id);
        }
    }
    if let Ok(allows) = store.list_rules_by_kind("network_temp_allow") {
        for item in allows.into_iter().filter(|r| r.active) {
            if let Ok(names) = serde_json::from_str::<Vec<String>>(&item.note) {
                let _ = restore_disabled_block_rules(&names);
            }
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
    if let Some(code) = try_dispatch_privileged_op(&args) {
        return ExitCode::from((code.clamp(0, 255)) as u8);
    }
    if let Some(code) = try_dispatch_sandbox_cli(&args) {
        return ExitCode::from((code.clamp(0, 255)) as u8);
    }
    if args.iter().any(|arg| arg == "--self-test") {
        return run_desktop_self_test();
    }
    let builder = tauri::Builder::default().invoke_handler(tauri::generate_handler![
        scan_bytes_ipc,
        scan_path_ipc,
        scan_url_ipc,
        scan_tree_ipc,
        get_external_tools_ipc,
        open_external_url_ipc,
        get_capabilities_ipc,
        list_processes_ipc,
        preview_group_action_ipc,
        mutate_group_ipc,
        apply_network_block_ipc,
        apply_network_block_batch_ipc,
        apply_temp_allow_ipc,
        apply_temp_allow_batch_ipc,
        clear_network_block_ipc,
        list_network_rules_ipc,
        toggle_os_firewall_rule_ipc,
        batch_mutate_os_firewall_rules_ipc,
        remove_os_firewall_rule_ipc,
        set_panic_lockdown_ipc,
        get_admin_snapshot_ipc,
        get_admin_session_status_ipc,
        unlock_admin_session_ipc,
        lock_admin_session_ipc,
        revoke_admin_holder_ipc,
        revoke_admin_batch_ipc,
        restore_admin_holder_ipc,
        grant_admin_temp_ipc,
        grant_admin_batch_ipc,
        apply_combined_app_access_ipc,
        request_app_elevation_ipc,
        get_sandbox_info_ipc,
        launch_sandboxed_ipc,
        get_extras_snapshot_ipc,
        quarantine_file_ipc,
        restore_quarantine_ipc,
        undo_all_ipc,
        check_virustotal_ipc,
        check_virustotal_url_ipc,
        submit_virustotal_file_ipc,
        get_vt_api_key_ipc,
        save_vt_api_key_ipc,
        pick_executable_ipc,
        pick_scan_target_ipc,
        save_report_ipc,
        list_installed_apps_ipc,
        list_sandbox_apps_ipc,
        save_sandbox_app_ipc,
        save_sandbox_group_ipc,
        remove_sandbox_app_ipc,
        launch_sandbox_app_ipc
    ]);
    if builder.run(tauri::generate_context!()).is_err() {
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
