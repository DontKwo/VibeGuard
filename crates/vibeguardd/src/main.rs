use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use vibeguard_platform::network::{apply_network_block, clear_network_block, set_panic_lockdown};
use vibeguard_platform::process_ctrl::mutate_process_group;
use vibeguard_platform::sandbox::{SandboxPolicy, launch_sandboxed};
use vibeguard_platform::{HelperCommand, validate_helper_command};
use vibeguard_policy::{PolicyStore, default_state_dir};

fn execute_command(store: &PolicyStore, cmd: HelperCommand) -> Result<String, String> {
    validate_helper_command(&cmd)?;
    match cmd {
        HelperCommand::Ping => Ok("pong".to_string()),
        HelperCommand::ApplyNetworkBlock {
            rule_id,
            app_path,
            medium,
            duration_secs,
        } => {
            let msg = apply_network_block(&rule_id, &app_path, medium)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let expires_at_unix = duration_secs.map(|secs| now + secs as i64);
            store.upsert_rule(&vibeguard_policy::TimedRuleRecord {
                id: rule_id,
                kind: "network_block".to_string(),
                target: app_path,
                action: "block".to_string(),
                medium,
                expires_at_unix,
                active: true,
                note: msg.clone(),
            })?;
            Ok(msg)
        }
        HelperCommand::ClearNetworkBlock { rule_id } => clear_network_block(&rule_id),
        HelperCommand::PanicLockdown { enable } => set_panic_lockdown(enable),
        HelperCommand::SuspendGroup { pids } => {
            let count = mutate_process_group("freeze", &pids)?;
            Ok(format!("Frozen {count} process(es)."))
        }
        HelperCommand::ResumeGroup { pids } => {
            let count = mutate_process_group("resume", &pids)?;
            Ok(format!("Resumed {count} process(es)."))
        }
        HelperCommand::TerminateGroup { pids } => {
            let count = mutate_process_group("stop", &pids)?;
            Ok(format!("Terminated {count} process(es)."))
        }
        HelperCommand::LaunchSandboxed {
            executable,
            args,
            preset,
            allow_network,
            time_limit_secs,
        } => {
            let mut policy = SandboxPolicy::from_preset(preset);
            policy.allow_network = allow_network;
            policy.time_limit_secs = time_limit_secs;
            let pid = launch_sandboxed(&executable, &args, &policy)?;
            Ok(format!("Launched sandboxed PID {pid}."))
        }
        HelperCommand::UndoAll => {
            let cleared = store.clear_all_rules()?;
            let _ = set_panic_lockdown(false);
            Ok(format!("Cleared {cleared} active rule(s)."))
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "--self-test") {
        let cmd = HelperCommand::Ping;
        if validate_helper_command(&cmd).is_err() {
            return ExitCode::from(2);
        }
        let _ = std::io::Write::write_all(&mut std::io::stdout(), b"vibeguardd self-test ok\n");
        return ExitCode::SUCCESS;
    }

    let db_path = default_state_dir().join("vibeguard.db");
    let Ok(store) = PolicyStore::open(&db_path) else {
        return ExitCode::from(3);
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs() as i64)
        .unwrap_or(0);
    let Ok((active, expired)) = store.reconcile_rules(now) else {
        return ExitCode::from(4);
    };

    if let Some(json_arg) = args.windows(2).find(|w| w[0] == "--exec-json").map(|w| &w[1]) {
        let Ok(cmd) = serde_json::from_str::<HelperCommand>(json_arg) else {
            return ExitCode::from(5);
        };
        return match execute_command(&store, cmd) {
            Ok(msg) => {
                let _ = std::io::Write::write_all(&mut std::io::stdout(), msg.as_bytes());
                ExitCode::SUCCESS
            }
            Err(err) => {
                let _ = std::io::Write::write_all(&mut std::io::stderr(), err.as_bytes());
                ExitCode::from(6)
            }
        };
    }

    let msg = format!(
        "vibeguardd reconciled {} active and {} expired rule(s)\n",
        active.len(),
        expired.len()
    );
    let _ = std::io::Write::write_all(&mut std::io::stdout(), msg.as_bytes());
    ExitCode::SUCCESS
}
