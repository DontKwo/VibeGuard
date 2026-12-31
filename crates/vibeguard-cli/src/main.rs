use std::path::Path;
use std::process::ExitCode;

use vibeguard_core::Scanner;
use vibeguard_core::types::{EngineProfile, ScanLimits, Verdict};
use vibeguard_platform::elevation::try_dispatch_privileged_op;
use vibeguard_platform::network::{clear_network_block, set_panic_lockdown};
use vibeguard_platform::resolve::{scan_disk_target, scan_url_with_config};
use vibeguard_platform::sandbox::{remove_sandbox_rule_artifacts, try_dispatch_sandbox_cli};
use vibeguard_platform::virustotal::lookup_virustotal_hash;
use vibeguard_platform::{build_runtime_eicar, detect_capabilities};
use vibeguard_policy::{PolicyStore, default_state_dir, hash_file_sha256};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = try_dispatch_privileged_op(&args) {
        return ExitCode::from((code.clamp(0, 255)) as u8);
    }
    if let Some(code) = try_dispatch_sandbox_cli(&args) {
        return ExitCode::from((code.clamp(0, 255)) as u8);
    }
    if args.iter().any(|arg| arg == "--self-test") {
        return run_self_test();
    }
    if args.iter().any(|arg| arg == "--recover") {
        return run_recovery();
    }
    if args.first().map(String::as_str) == Some("capabilities") {
        let caps = detect_capabilities(false);
        if let Ok(json) = serde_json::to_string_pretty(&caps) {
            let _ = std::io::Write::write_all(&mut std::io::stdout(), json.as_bytes());
        }
        return ExitCode::SUCCESS;
    }
    if args.first().map(String::as_str) == Some("vt")
        && let Some(target) = args.get(1)
    {
        return run_virustotal(target, &args);
    }
    if args.first().map(String::as_str) == Some("scan")
        && let Some(target) = args.get(1)
    {
        return run_scan(Path::new(target));
    }
    let usage = "Usage: vibeguardctl <scan <path> | vt <file_or_sha256> [--api-key <k>] | capabilities | --self-test | --recover>\n";
    let _ = std::io::Write::write_all(&mut std::io::stdout(), usage.as_bytes());
    ExitCode::SUCCESS
}

fn run_self_test() -> ExitCode {
    let Ok(scanner) = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default()) else {
        return ExitCode::from(2);
    };
    let eicar = build_runtime_eicar();
    let eicar_report = scanner.scan_bytes("eicar.com", &eicar, None, &[]);
    if eicar_report.verdict != Verdict::KnownMalicious {
        return ExitCode::from(3);
    }
    let clean_report = scanner.scan_bytes("hello.txt", b"harmless text", None, &[]);
    if clean_report.verdict != Verdict::NoThreatsFound {
        return ExitCode::from(4);
    }
    let _ = std::io::Write::write_all(&mut std::io::stdout(), b"vibeguardctl self-test ok\n");
    ExitCode::SUCCESS
}

fn run_recovery() -> ExitCode {
    let db_path = default_state_dir().join("vibeguard.db");
    let Ok(store) = PolicyStore::open(&db_path) else {
        return ExitCode::from(5);
    };
    if let Ok(net_ids) = store.list_active_rule_ids("network") {
        for id in net_ids {
            let _ = clear_network_block(&id);
        }
    }
    if let Ok(sandbox_apps) = store.list_sandbox_apps() {
        for app in sandbox_apps {
            remove_sandbox_rule_artifacts(&app);
            let _ = store.remove_sandbox_app(&app.id);
        }
    }
    let _ = set_panic_lockdown(false);
    let Ok(cleared) = store.clear_all_rules() else {
        return ExitCode::from(6);
    };
    let msg = format!("Recovery mode cleared {cleared} active rule(s) and restored sandbox overrides.\n");
    let _ = std::io::Write::write_all(&mut std::io::stdout(), msg.as_bytes());
    ExitCode::SUCCESS
}

fn run_virustotal(target: &str, args: &[String]) -> ExitCode {
    let path = Path::new(target);
    let sha256 = if path.is_file() {
        match hash_file_sha256(path) {
            Ok(h) => h,
            Err(err) => {
                let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("{err}\n").as_bytes());
                return ExitCode::from(1);
            }
        }
    } else {
        target.to_string()
    };
    let api_key = args
        .windows(2)
        .find(|w| w[0] == "--api-key")
        .map(|w| w[1].clone())
        .or_else(|| {
            let db_path = default_state_dir().join("vibeguard.db");
            PolicyStore::open(&db_path).ok().and_then(|s| s.get_setting("vt_api_key").ok().flatten())
        });
    let review = lookup_virustotal_hash(&sha256, api_key.as_deref());
    if let Ok(json) = serde_json::to_string_pretty(&review) {
        let _ = std::io::Write::write_all(&mut std::io::stdout(), json.as_bytes());
    }
    ExitCode::SUCCESS
}

fn run_scan(path: &Path) -> ExitCode {
    let Ok(scanner) = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default()) else {
        return ExitCode::from(2);
    };
    let target_raw = path.to_string_lossy();
    let target_str = target_raw.as_ref();
    let report = if target_str.starts_with("http://") || target_str.starts_with("https://") {
        match scan_url_with_config(&scanner, target_str, &vibeguard_core::types::ScanToolConfig::default()) {
            Ok(res) => res,
            Err(err) => {
                let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("{err}\n").as_bytes());
                return ExitCode::from(1);
            }
        }
    } else {
        match scan_disk_target(&scanner, path) {
            Ok(res) => res,
            Err(err) => {
                let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("{err}\n").as_bytes());
                return ExitCode::from(1);
            }
        }
    };
    if let Ok(json) = serde_json::to_string_pretty(&report) {
        let _ = std::io::Write::write_all(&mut std::io::stdout(), json.as_bytes());
    }
    ExitCode::SUCCESS
}
