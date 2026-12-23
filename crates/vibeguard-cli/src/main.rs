use std::path::Path;
use std::process::ExitCode;

use vibeguard_core::Scanner;
use vibeguard_core::types::{EngineProfile, ScanLimits, Verdict, VirtualEntry};
use vibeguard_platform::network::{clear_network_block, set_panic_lockdown};
use vibeguard_platform::sandbox::{remove_sandbox_rule_artifacts, try_dispatch_sandbox_cli};
use vibeguard_platform::virustotal::lookup_virustotal_hash;
use vibeguard_platform::{build_runtime_eicar, detect_capabilities, read_download_origin};
use vibeguard_policy::{PolicyStore, default_state_dir, hash_file_sha256};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
    if path.is_dir() {
        let mut entries = Vec::new();
        collect_dir_entries(path, path, &mut entries);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "folder".to_string());
        let report = scanner.scan_virtual_tree(&name, &entries, None);
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            let _ = std::io::Write::write_all(&mut std::io::stdout(), json.as_bytes());
        }
        return ExitCode::SUCCESS;
    }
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

fn collect_dir_entries(root: &Path, dir: &Path, out: &mut Vec<VirtualEntry>) {
    if out.len() >= 1024 {
        return;
    }
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        if out.len() >= 1024 {
            break;
        }
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if matches!(
            name.as_ref(),
            ".git" | ".toolchain" | ".gradle" | "__pycache__" | "target" | "node_modules" | "dist" | "build" | ".venv"
        ) {
            continue;
        }
        if path.is_dir() {
            collect_dir_entries(root, &path, out);
        } else if path.is_file()
            && let Ok(meta) = std::fs::metadata(&path)
            && meta.len() <= 512 * 1024
            && let Ok(data) = std::fs::read(&path)
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(VirtualEntry { path: rel, data });
        }
    }
}
