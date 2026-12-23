use vibeguard_platform::admin_ctrl::running_elevation_remediation;
use vibeguard_platform::process_ctrl::{build_process_tree, preview_group_action};
use vibeguard_platform::sandbox::SandboxPolicy;
use vibeguard_platform::{
    HelperCommand, ProcessEntry, SandboxPreset, detect_capabilities, group_processes,
    is_critical_process, list_processes, validate_helper_command,
};

#[test]
fn protects_critical_processes_and_validates_commands() {
    assert!(is_critical_process(4, "System"));
    #[cfg(target_os = "windows")]
    assert!(is_critical_process(100, "lsass.exe"));
    #[cfg(not(target_os = "windows"))]
    assert!(is_critical_process(100, "systemd"));
    assert!(!is_critical_process(4242, "harmless_worker.exe"));

    let bad_cmd = HelperCommand::SuspendGroup { pids: vec![4, 1200] };
    assert!(validate_helper_command(&bad_cmd).is_err());

    let good_cmd = HelperCommand::Ping;
    assert!(validate_helper_command(&good_cmd).is_ok());
}

#[test]
fn builds_tree_groups_and_previews_safely() {
    let sample = vec![
        ProcessEntry {
            pid: 4,
            ppid: 0,
            name: "System".to_string(),
            exe_path: None,
            publisher: None,
            is_elevated: true,
            is_critical: true,
        },
        ProcessEntry {
            pid: 1000,
            ppid: 4,
            name: "sample_worker.exe".to_string(),
            exe_path: Some("apps/sample/sample_worker.exe".to_string()),
            publisher: Some("Example Org".to_string()),
            is_elevated: false,
            is_critical: false,
        },
        ProcessEntry {
            pid: 1001,
            ppid: 1000,
            name: "svchost.exe".to_string(),
            exe_path: None,
            publisher: None,
            is_elevated: false,
            is_critical: false,
        },
    ];

    let tree = build_process_tree(&sample);
    assert_eq!(tree.len(), 1);
    assert_eq!(tree[0].children.len(), 1);

    let groups = group_processes(&sample);
    assert!(groups.iter().any(|g| g.name_hint_only));
    assert!(groups.iter().any(|g| g.match_basis == "publisher"));

    let preview = preview_group_action("freeze", &[4, 1000], &sample);
    assert_eq!(preview.target_pids, vec![1000]);
    assert_eq!(preview.skipped_critical_pids, vec![4]);
}

#[test]
fn reports_honest_capabilities_and_sandbox_presets() {
    let caps = detect_capabilities(false);
    assert!(!caps.features.is_empty());

    let live = list_processes();
    assert!(!live.is_empty());

    let strict = SandboxPolicy::from_preset(SandboxPreset::StrictOffline);
    assert!(!strict.allow_network);
    assert!(!strict.allow_admin);
    assert!(running_elevation_remediation(999).contains("Freeze, Terminate, or Restart unelevated"));
}
