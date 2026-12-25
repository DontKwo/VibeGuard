use std::collections::BTreeMap;

use vibeguard_policy::{
    NetworkMedium, PolicyStore, SandboxAppRule, TimedRuleRecord, can_restrict_admin_account,
    decode_quarantine_blob, diff_snapshots, encode_quarantine_blob,
};

#[test]
fn reconciles_expired_and_active_rules_across_restarts() {
    let temp_dir = std::env::temp_dir().join(format!("vg-policy-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let db_path = temp_dir.join("policy.db");

    let store = PolicyStore::open(&db_path).expect("open db");
    store
        .upsert_rule(&TimedRuleRecord {
            id: "r-expired".to_string(),
            kind: "network_block".to_string(),
            target: "curl".to_string(),
            action: "block".to_string(),
            medium: NetworkMedium::Wifi,
            expires_at_unix: Some(100),
            active: true,
            note: "10 min block".to_string(),
        })
        .expect("insert expired");
    store
        .upsert_rule(&TimedRuleRecord {
            id: "r-active".to_string(),
            kind: "network_block".to_string(),
            target: "python".to_string(),
            action: "block".to_string(),
            medium: NetworkMedium::All,
            expires_at_unix: Some(500),
            active: true,
            note: "active block".to_string(),
        })
        .expect("insert active");

    let (active, expired) = store.reconcile_rules(200).expect("reconcile");
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, "r-active");
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].id, "r-expired");

    let cleared = store.clear_all_rules().expect("clear all");
    assert_eq!(cleared, 1);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn protects_last_admin_account_and_roundtrips_quarantine_and_diffs() {
    let admins = vec!["Administrator".to_string()];
    assert!(!can_restrict_admin_account(&admins, "administrator"));
    let two_admins = vec!["Administrator".to_string(), "Operator".to_string()];
    assert!(can_restrict_admin_account(&two_admins, "Operator"));

    let raw = b"MZsample-executable";
    let vault = encode_quarantine_blob(raw);
    assert!(!vault.starts_with(b"MZ"));
    let decoded = decode_quarantine_blob(&vault).expect("decode vault");
    assert_eq!(decoded, raw);

    let mut before = BTreeMap::new();
    before.insert("a.txt".to_string(), "111".to_string());
    let mut after = BTreeMap::new();
    after.insert("a.txt".to_string(), "222".to_string());
    after.insert("b.exe".to_string(), "333".to_string());
    let diff = diff_snapshots(&before, &after, &[], &["HKCU\\Run\\Updater".to_string()]);
    assert_eq!(diff.added_files, vec!["b.exe"]);
    assert_eq!(diff.modified_files, vec!["a.txt"]);
    assert_eq!(diff.added_startup_entries.len(), 1);
}

#[test]
fn persists_sandbox_app_rules_and_settings() {
    let temp_dir = std::env::temp_dir().join(format!("vg-sbx-policy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let store = PolicyStore::open(&temp_dir.join("policy.db")).expect("open db");

    store.set_setting("vt_api_key", "test-key-123").expect("save key");
    assert_eq!(store.get_setting("vt_api_key").expect("get key").as_deref(), Some("test-key-123"));

    let rule = SandboxAppRule {
        id: "app-1".to_string(),
        group_name: "Untrusted Tools".to_string(),
        app_name: "SampleEditor".to_string(),
        executable_path: "apps/editor/sample-editor.exe".to_string(),
        preset: "strict_offline".to_string(),
        allow_network: false,
        allow_camera_mic: false,
        allow_clipboard: false,
        allow_child_processes: false,
        allow_devices: false,
        memory_limit_mb: 512,
        time_limit_secs: Some(300),
        shared_folder: None,
        wrapper_path: Some("wrappers/app-1.cmd".to_string()),
        desktop_shortcut_path: None,
        ifeo_intercept_enabled: false,
        enabled: true,
    };
    store.upsert_sandbox_app(&rule).expect("insert sandbox rule");
    let listed = store.list_sandbox_apps().expect("list sandbox rules");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].app_name, "SampleEditor");

    store.remove_sandbox_app("app-1").expect("remove sandbox rule");
    assert!(store.list_sandbox_apps().expect("empty").is_empty());
    let _ = std::fs::remove_dir_all(&temp_dir);
}
