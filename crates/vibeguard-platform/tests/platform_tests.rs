use std::io::{Read, Write};
use std::net::TcpListener;

use vibeguard_core::Scanner;
use vibeguard_core::types::{ContentKind, EngineProfile, ScanLimits, ScanToolConfig, Verdict};
use vibeguard_platform::admin_ctrl::running_elevation_remediation;
use vibeguard_platform::process_ctrl::{build_process_tree, preview_group_action};
use vibeguard_platform::resolve::{resolve_scan_target, scan_disk_target, scan_url_with_config};
use vibeguard_platform::sandbox::{
    SandboxPolicy, create_sandbox_wrapper_and_shortcut, discover_installed_apps,
    remove_sandbox_rule_artifacts,
};
use vibeguard_platform::virustotal::{
    direct_virustotal_urls, lookup_virustotal_hash, parse_virustotal_v3_response,
};
use vibeguard_platform::{
    HelperCommand, ProcessEntry, SandboxPreset, detect_capabilities, group_processes,
    is_critical_process, list_processes, validate_helper_command,
};
use vibeguard_policy::SandboxAppRule;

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

#[test]
fn builds_virustotal_links_and_parses_v3_reports() {
    let hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    let (report_url, _) = direct_virustotal_urls(hash);
    assert_eq!(report_url, format!("https://www.virustotal.com/gui/file/{hash}"));

    let no_key = lookup_virustotal_hash(hash, None);
    assert_eq!(no_key.status, "needs_api_key");
    assert_eq!(no_key.report_url, report_url);

    let sample_json = r#"{
      "data": {
        "attributes": {
          "meaningful_name": "demo.exe",
          "last_analysis_stats": {
            "malicious": 1,
            "suspicious": 0,
            "undetected": 68,
            "harmless": 0
          },
          "last_analysis_results": {
            "ClamAV": {"category": "malicious", "result": "Eicar-Test-Signature"},
            "OtherAV": {"category": "undetected", "result": null}
          }
        }
      }
    }"#;
    let parsed = parse_virustotal_v3_response(hash, &report_url, "", "inst", sample_json);
    assert_eq!(parsed.status, "ok");
    assert_eq!(parsed.malicious_count, 1);
    assert_eq!(parsed.undetected_count, 68);
    assert_eq!(parsed.flagged_vendors, vec!["ClamAV: Eicar-Test-Signature"]);

    let _apps = discover_installed_apps();

    let mut rule = SandboxAppRule {
        id: format!("test-wrap-{}", std::process::id()),
        group_name: "Untrusted Tools".to_string(),
        app_name: "DummyApp".to_string(),
        executable_path: "dummy.exe".to_string(),
        preset: "strict_offline".to_string(),
        allow_network: false,
        allow_camera_mic: false,
        allow_clipboard: false,
        allow_child_processes: false,
        allow_devices: false,
        memory_limit_mb: 512,
        time_limit_secs: Some(60),
        shared_folder: None,
        wrapper_path: None,
        desktop_shortcut_path: None,
        ifeo_intercept_enabled: false,
        enabled: true,
    };
    create_sandbox_wrapper_and_shortcut(&mut rule, false).expect("create wrapper");
    let wrapper = rule.wrapper_path.clone().expect("wrapper path set");
    assert!(std::path::Path::new(&wrapper).is_file());
    remove_sandbox_rule_artifacts(&rule);
    assert!(!std::path::Path::new(&wrapper).exists());
}

#[test]
fn resolves_shortcuts_and_scans_resolved_target() {
    let dir = std::env::temp_dir().join(format!("vg-resolve-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");

    let target_file = dir.join("payload.ps1");
    let stager = [
        "powershell -EncodedCommand ",
        "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=",
    ]
    .concat();
    std::fs::write(&target_file, stager.as_bytes()).expect("write stager target");

    let desktop_shortcut = dir.join("launch.desktop");
    std::fs::write(
        &desktop_shortcut,
        format!("[Desktop Entry]\nType=Application\nName=Launch\nExec=\"{}\"\n", target_file.display()),
    )
    .expect("write desktop shortcut");

    let resolved = resolve_scan_target(&desktop_shortcut).expect("resolve desktop shortcut");
    assert!(resolved.was_redirected);
    assert_eq!(
        resolved.resolved_path.file_name().and_then(|s| s.to_str()),
        Some("payload.ps1")
    );

    let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default()).expect("scanner");
    let report = scan_disk_target(&scanner, &desktop_shortcut).expect("scan resolved target");
    assert_eq!(report.verdict, Verdict::Suspicious);
    assert!(report.reasons.iter().any(|r| r.contains("Resolved link target:")));

    let (vt_url, _) = vibeguard_platform::virustotal::direct_virustotal_web_url("https://example.com");
    assert_eq!(
        vt_url,
        "https://www.virustotal.com/gui/search?query=https%3A%2F%2Fexample.com"
    );
    assert!(vibeguard_platform::elevation::open_external_url("javascript:alert(1)").is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scans_current_and_local_dontkwo_repos_without_false_flags() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("VibeGuard repo root");

    let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default()).expect("scanner");
    let vg_report = scan_disk_target(&scanner, repo_root).expect("scan VibeGuard repo");
    assert_eq!(
        vg_report.verdict,
        Verdict::NoThreatsFound,
        "VibeGuard repo false-flagged: {:?}",
        vg_report.findings
    );

    if let Some(projects_dir) = repo_root.parent() {
        for sibling in [
            "ai-dev-tools",
            "AutoSpanish",
            "CarFinder",
            "dontkwo.github.io",
            "formulaflash",
            "FOSSEverything",
            "MovePlanner",
            "OpenRecipeBook",
            "OpenUniversalRadio",
            "RocketAutoDesigner",
            "sane-windows",
            "time-is-money-sim",
            "vaultpilot",
        ] {
            let sibling_path = projects_dir.join(sibling);
            if sibling_path.is_dir() {
                let rep = scan_disk_target(&scanner, &sibling_path).expect("scan sibling repo");
                assert_eq!(
                    rep.verdict,
                    Verdict::NoThreatsFound,
                    "Repo {sibling} false-flagged: {:?}",
                    rep.findings
                );
            }
        }
    }

    let reports_dir = vibeguard_platform::sandbox::preferred_reports_dir();
    assert!(reports_dir.ends_with("reports"));
}

#[test]
fn remote_url_scanner_fetches_and_scans_actual_executable_and_flags_html_spoof() {

    let mut valid_pe = vec![0u8; 256];
    valid_pe[0] = b'M';
    valid_pe[1] = b'Z';
    valid_pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    valid_pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    valid_pe[0x44..0x46].copy_from_slice(&0x014cu16.to_le_bytes());
    valid_pe[0x54..0x56].copy_from_slice(&0x00e0u16.to_le_bytes());
    valid_pe[0x56..0x58].copy_from_slice(&0x0102u16.to_le_bytes());
    valid_pe[0x58..0x5a].copy_from_slice(&0x010bu16.to_le_bytes());

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test server");
    let addr = listener.local_addr().expect("local addr");

    let handle = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.contains("/fake.exe") {
                    let body = b"<!doctype html><html><body>fake download</body></html>";
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(body);
                } else {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        valid_pe.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&valid_pe);
                }
            }
        }
    });

    let scanner = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default()).expect("scanner");
    let mut cfg = ScanToolConfig::default();
    cfg.use_defender_cli = false;
    cfg.use_authenticode = false;
    cfg.use_circl_hashlookup = false;

    let exe_url = format!("http://{addr}/releases/DemoTool.exe");
    let pe_rep = scan_url_with_config(&scanner, &exe_url, &cfg).expect("scan real exe link");
    assert_eq!(pe_rep.detected_type, ContentKind::WindowsPe);
    assert_eq!(pe_rep.size_bytes, 256);
    assert!(pe_rep.origin_hint.as_deref().is_some_and(|h| h.contains(&exe_url)));
    assert_eq!(pe_rep.verdict, Verdict::NoThreatsFound, "findings: {:?}", pe_rep.findings);

    let spoof_url = format!("http://{addr}/fake.exe");
    let html_rep = scan_url_with_config(&scanner, &spoof_url, &cfg).expect("scan spoofed html link");
    assert_eq!(html_rep.verdict, Verdict::Suspicious);
    assert!(html_rep.findings.iter().any(|f| f.id == "URL_HTML_NOT_EXECUTABLE"));

    let _ = handle.join();
}
