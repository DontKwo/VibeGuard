use std::process::{Command, Output};

use vibeguard_policy::NetworkMedium;

use crate::resolve::resolve_target_executable_string;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Runs a system firewall command cleanly without flashing a Windows console window.
fn run_hidden_command(program: &str, args: &[&str]) -> Result<Output, String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output().map_err(|err| format!("{program} failed: {err}"))
}

/// Applies an outbound per-application block rule using OS-native firewall controls.
pub fn apply_network_block(
    rule_id: &str,
    app_path: &str,
    medium: NetworkMedium,
) -> Result<String, String> {
    if app_path.trim().is_empty() || app_path.contains('\0') {
        return Err("Invalid application path for network block.".to_string());
    }
    let resolved_app = resolve_target_executable_string(app_path);
    let app_path = resolved_app.as_str();

    #[cfg(target_os = "windows")]
    {
        let rule_name = format!("VibeGuard_{rule_id}");
        let interface_type = match medium {
            NetworkMedium::Wifi => "wireless",
            NetworkMedium::Wired => "lan",
            NetworkMedium::MobileData => "ras",
            NetworkMedium::All => "any",
        };
        let args = [
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            "action=block",
            &format!("program={app_path}"),
            &format!("interfacetype={interface_type}"),
            "enable=yes",
        ];
        let out = run_hidden_command("netsh", &args)?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        return Ok(format!("Applied Windows Firewall block rule {rule_name}."));
    }

    #[cfg(target_os = "linux")]
    {
        let _ = medium;
        let out = run_hidden_command(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                "vibeguard",
                "output",
                "meta",
                "skuid",
                app_path,
                "drop",
            ],
        )?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        return Ok(format!("Applied Linux nftables rule {rule_id}."));
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (rule_id, medium);
        return Err(
            "macOS per-app path blocking requires Apple-approved NEFilterDataProvider entitlement; use pfctl anchor rules for IP/port filtering."
                .to_string(),
        );
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = medium;
        Err("Unsupported platform for network rule enforcement.".to_string())
    }
}

/// Removes a previously applied VibeGuard network block rule.
pub fn clear_network_block(rule_id: &str) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        let rule_name = format!("VibeGuard_{rule_id}");
        let out = run_hidden_command(
            "netsh",
            &["advfirewall", "firewall", "delete", "rule", &format!("name={rule_name}")],
        )?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        return Ok(format!("Cleared Windows Firewall rule {rule_name}."));
    }

    #[cfg(target_os = "linux")]
    {
        let out = run_hidden_command("nft", &["flush", "chain", "inet", "vibeguard", "output"])?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        return Ok(format!("Cleared Linux nftables rules for {rule_id}."));
    }

    #[cfg(target_os = "macos")]
    {
        let out = run_hidden_command("pfctl", &["-a", "vibeguard", "-F", "rules"])?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        return Ok(format!("Flushed macOS pfctl anchor for {rule_id}."));
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Err(format!("Unsupported platform clearing {rule_id}."))
    }
}

/// Toggles global panic outbound lockdown while keeping local loopback intact.
pub fn set_panic_lockdown(enable: bool) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        let policy = if enable {
            "outbound=block"
        } else {
            "outbound=allow"
        };
        let out = run_hidden_command(
            "netsh",
            &["advfirewall", "set", "allprofiles", "firewallpolicy", &format!("blockinbound,{policy}")],
        )?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        return Ok(if enable {
            "Panic lockdown enabled across Windows Firewall profiles.".to_string()
        } else {
            "Panic lockdown cleared; outbound default restored.".to_string()
        });
    }

    #[cfg(target_os = "linux")]
    {
        let cmd = if enable {
            ["add", "rule", "inet", "vibeguard", "output", "oifname", "!=lo", "drop"]
        } else {
            ["flush", "table", "inet", "vibeguard", "", "", "", ""]
        };
        let out = if enable {
            run_hidden_command("nft", &cmd)?
        } else {
            run_hidden_command("nft", &["flush", "table", "inet", "vibeguard"])?
        };
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        return Ok(if enable {
            "Linux panic lockdown active.".to_string()
        } else {
            "Linux panic lockdown cleared.".to_string()
        });
    }

    #[cfg(target_os = "macos")]
    {
        let args = if enable {
            vec!["-e"]
        } else {
            vec!["-a", "vibeguard", "-F", "all"]
        };
        let out = run_hidden_command("pfctl", &args)?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        return Ok(if enable {
            "macOS pfctl panic state applied.".to_string()
        } else {
            "macOS pfctl panic rules flushed.".to_string()
        });
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = enable;
        Err("Panic lockdown unavailable on this platform.".to_string())
    }
}
