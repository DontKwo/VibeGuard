use std::path::Path;
use std::process::ExitCode;

use vibeguard_core::Scanner;
use vibeguard_core::types::{EngineProfile, ScanLimits, Verdict};
use vibeguard_platform::{detect_capabilities, read_download_origin};
use vibeguard_policy::{PolicyStore, default_state_dir};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
    if args.first().map(String::as_str) == Some("scan")
        && let Some(target) = args.get(1)
    {
        return run_scan(Path::new(target));
    }
    let usage = "Usage: vibeguardctl <scan <path> | capabilities | --self-test | --recover>\n";
    let _ = std::io::Write::write_all(&mut std::io::stdout(), usage.as_bytes());
    ExitCode::SUCCESS
}

fn run_self_test() -> ExitCode {
    let Ok(scanner) = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default()) else {
        return ExitCode::from(2);
    };
    let eicar = [
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR".as_slice(),
        b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".as_slice(),
    ]
    .concat();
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
    let Ok(cleared) = store.clear_all_rules() else {
        return ExitCode::from(6);
    };
    let msg = format!("Recovery mode cleared {cleared} active rule(s).\n");
    let _ = std::io::Write::write_all(&mut std::io::stdout(), msg.as_bytes());
    ExitCode::SUCCESS
}

fn run_scan(path: &Path) -> ExitCode {
    let Ok(scanner) = Scanner::new(EngineProfile::DesktopFull, ScanLimits::default()) else {
        return ExitCode::from(2);
    };
    let Ok(bytes) = std::fs::read(path) else {
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"Failed to read target file\n");
        return ExitCode::from(1);
    };
    let origin = read_download_origin(path);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string());
    let report = scanner.scan_bytes(&name, &bytes, origin, &[]);
    if let Ok(json) = serde_json::to_string_pretty(&report) {
        let _ = std::io::Write::write_all(&mut std::io::stdout(), json.as_bytes());
    }
    ExitCode::SUCCESS
}
