use std::process::{Command, Output};

use serde::{Deserialize, Serialize};
use vibeguard_policy::NetworkMedium;

#[cfg(target_os = "windows")]
use crate::elevation::{PrivilegedOp, execute_privileged_op};
use crate::resolve::{expand_path_env, resolve_target_executable_string};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Unified firewall rule discovered from the OS firewall store or VibeGuard timed ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemFirewallRule {
    pub id: String,
    pub rule_name: String,
    pub display_name: String,
    pub direction: String,
    pub action: String,
    pub enabled: bool,
    pub program: Option<String>,
    pub profile: String,
    pub source: String,
    pub expires_at_unix: Option<i64>,
    pub temporary_kind: Option<String>,
}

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

#[cfg(target_os = "windows")]
fn is_elevation_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("elevation")
        || lower.contains("administrator")
        || lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("operation not permitted")
}

#[cfg(target_os = "windows")]
fn run_netsh_with_elevation(args: Vec<String>) -> Result<String, String> {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = run_hidden_command("netsh", &refs)?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let combined = if stderr.is_empty() { stdout } else { stderr };
    if is_elevation_error(&combined) {
        return execute_privileged_op(&PrivilegedOp::NetshArgs { args });
    }
    Err(combined)
}

#[cfg(target_os = "windows")]
fn run_powershell_with_elevation(script: String) -> Result<String, String> {
    let out = run_hidden_command(
        "powershell",
        &["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script],
    )?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let combined = if stderr.is_empty() { stdout } else { stderr };
    if is_elevation_error(&combined) {
        return execute_privileged_op(&PrivilegedOp::PowershellScript { script });
    }
    Err(combined)
}

#[cfg(target_os = "windows")]
fn escape_ps_single_quoted(raw: &str) -> String {
    raw.replace('\0', "").replace('\'', "''")
}

fn normalize_path_cmp(raw: &str) -> String {
    expand_path_env(raw)
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase()
}

/// Lists OS-level per-application firewall rules across Windows Defender Firewall, nftables, or pfctl.
pub fn discover_system_firewall_rules() -> Vec<SystemFirewallRule> {
    #[cfg(target_os = "windows")]
    {
        let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$appMap = @{}
foreach ($f in (Get-NetFirewallApplicationFilter)) {
  if ($f.Program -and $f.Program -ne 'Any') {
    $appMap[$f.InstanceID] = [string]$f.Program
  }
}
$rows = @()
foreach ($r in (Get-NetFirewallRule)) {
  if ($appMap.ContainsKey($r.InstanceID)) {
    $rows += [pscustomobject]@{
      rule_name = [string]$r.Name
      display_name = [string]$r.DisplayName
      direction = ([string]$r.Direction).ToLowerInvariant()
      action = ([string]$r.Action).ToLowerInvariant()
      enabled = ($r.Enabled -eq 'True' -or $r.Enabled -eq 1 -or ([string]$r.Enabled) -eq '1')
      program = [string]$appMap[$r.InstanceID]
      profile = ([string]$r.Profile).ToLowerInvariant()
    }
  }
}
if ($rows.Count -eq 0) { '[]' } elseif ($rows.Count -eq 1) { '[' + ($rows[0] | ConvertTo-Json -Compress) + ']' } else { $rows | ConvertTo-Json -Compress }
"#;
        let Ok(out) = run_hidden_command(
            "powershell",
            &["-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
        ) else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&out.stdout);
        #[derive(Deserialize)]
        struct RawWinRule {
            rule_name: String,
            display_name: String,
            direction: String,
            action: String,
            enabled: bool,
            program: String,
            profile: String,
        }
        let parsed: Vec<RawWinRule> = serde_json::from_str(text.trim()).unwrap_or_default();
        let mut results: Vec<SystemFirewallRule> = parsed
            .into_iter()
            .filter(|r| !r.program.trim().is_empty())
            .map(|r| {
                let expanded = expand_path_env(&r.program);
                let is_vg = r.rule_name.starts_with("VibeGuard_") || r.display_name.starts_with("VibeGuard_");
                SystemFirewallRule {
                    id: r.rule_name.strip_prefix("VibeGuard_").unwrap_or(&r.rule_name).to_string(),
                    rule_name: r.rule_name,
                    display_name: r.display_name,
                    direction: r.direction,
                    action: r.action,
                    enabled: r.enabled,
                    program: Some(expanded),
                    profile: r.profile,
                    source: if is_vg { "vibeguard".to_string() } else { "windows_firewall".to_string() },
                    expires_at_unix: None,
                    temporary_kind: None,
                }
            })
            .collect();
        // Sort blocks before allows, enabled before disabled.
        results.sort_by(|a, b| {
            let block_cmp = (b.action == "block").cmp(&(a.action == "block"));
            if block_cmp != std::cmp::Ordering::Equal {
                return block_cmp;
            }
            let en_cmp = b.enabled.cmp(&a.enabled);
            if en_cmp != std::cmp::Ordering::Equal {
                return en_cmp;
            }
            a.display_name.to_ascii_lowercase().cmp(&b.display_name.to_ascii_lowercase())
        });
        return results;
    }

    #[cfg(target_os = "linux")]
    {
        let mut out_rules = Vec::new();
        if let Ok(out) = run_hidden_command("nft", &["list", "table", "inet", "vibeguard"])
            && out.status.success()
        {
            for (idx, line) in String::from_utf8_lossy(&out.stdout).lines().enumerate() {
                if line.contains("drop") {
                    out_rules.push(SystemFirewallRule {
                        id: format!("nft-{idx}"),
                        rule_name: format!("nft-{idx}"),
                        display_name: line.trim().to_string(),
                        direction: "outbound".to_string(),
                        action: "block".to_string(),
                        enabled: true,
                        program: None,
                        profile: "all".to_string(),
                        source: "linux_firewall".to_string(),
                        expires_at_unix: None,
                        temporary_kind: None,
                    });
                }
            }
        }
        return out_rules;
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Vec::new()
    }
}

/// Applies an outbound per-application block rule using OS-native firewall controls (auto-elevating on UAC if needed).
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
        let args = vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            format!("name={rule_name}"),
            "dir=out".to_string(),
            "action=block".to_string(),
            format!("program={app_path}"),
            format!("interfacetype={interface_type}"),
            "enable=yes".to_string(),
        ];
        run_netsh_with_elevation(args)?;
        return Ok(format!("Applied Windows Firewall block rule for {app_path}."));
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

/// Temporarily disables matching OS firewall block rules for `app_path` so it can access the network,
/// returning the list of disabled Windows Firewall rule names so they can be restored cleanly on expiry.
pub fn apply_temporary_allow_for_app(app_path: &str) -> Result<Vec<String>, String> {
    let resolved_app = resolve_target_executable_string(app_path);
    let target_norm = normalize_path_cmp(&resolved_app);
    if target_norm.is_empty() {
        return Err("Select a valid program path first.".to_string());
    }

    #[cfg(target_os = "windows")]
    {
        let rules = discover_system_firewall_rules();
        let matching_blocks: Vec<String> = rules
            .into_iter()
            .filter(|r| {
                r.enabled
                    && r.action == "block"
                    && r.program
                        .as_deref()
                        .is_some_and(|p| normalize_path_cmp(p) == target_norm)
            })
            .map(|r| r.rule_name)
            .collect();

        if matching_blocks.is_empty() {
            return Err("No active Windows Firewall block rules matched this executable. Because Windows allows outbound traffic by default unless blocked, temporary allow applies to currently blocked apps.".to_string());
        }

        let mut statements = Vec::new();
        for rule_name in &matching_blocks {
            let esc = escape_ps_single_quoted(rule_name);
            statements.push(format!("Disable-NetFirewallRule -Name '{esc}' -ErrorAction Stop"));
        }
        run_powershell_with_elevation(statements.join("; "))?;
        return Ok(matching_blocks);
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = target_norm;
        Err("Temporary allow bypass of existing firewall blocks is implemented on Windows Firewall.".to_string())
    }
}

/// Re-enables previously disabled Windows Firewall block rules cleanly.
pub fn restore_disabled_block_rules(rule_names: &[String]) -> Result<(), String> {
    if rule_names.is_empty() {
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        let statements: Vec<String> = rule_names
            .iter()
            .map(|n| format!("Enable-NetFirewallRule -Name '{}' -ErrorAction SilentlyContinue", escape_ps_single_quoted(n)))
            .collect();
        run_powershell_with_elevation(statements.join("; "))?;
    }
    Ok(())
}

/// Toggles an arbitrary OS firewall rule by its system `rule_name` (enable or disable).
pub fn set_os_firewall_rule_enabled(rule_name: &str, enable: bool) -> Result<String, String> {
    if rule_name.trim().is_empty() {
        return Err("Missing firewall rule name.".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        let esc = escape_ps_single_quoted(rule_name);
        let cmd = if enable {
            format!("Enable-NetFirewallRule -Name '{esc}' -ErrorAction Stop")
        } else {
            format!("Disable-NetFirewallRule -Name '{esc}' -ErrorAction Stop")
        };
        run_powershell_with_elevation(cmd)?;
        return Ok(format!(
            "{} firewall rule {}.",
            if enable { "Enabled" } else { "Disabled" },
            rule_name
        ));
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = enable;
        Err("Per-rule toggling is only supported on Windows Firewall.".to_string())
    }
}

/// Removes either a VibeGuard rule (`VibeGuard_{id}`) or an existing OS firewall rule by exact name.
pub fn remove_os_firewall_rule(rule_name: &str) -> Result<String, String> {
    if rule_name.trim().is_empty() {
        return Err("Missing firewall rule name.".to_string());
    }
    #[cfg(target_os = "windows")]
    {
        let esc = escape_ps_single_quoted(rule_name);
        let script = format!("Remove-NetFirewallRule -Name '{esc}' -ErrorAction Stop");
        run_powershell_with_elevation(script)?;
        return Ok(format!("Removed Windows Firewall rule {rule_name}."));
    }
    #[cfg(not(target_os = "windows"))]
    {
        clear_network_block(rule_name)
    }
}

/// Removes a previously applied VibeGuard network block rule.
pub fn clear_network_block(rule_id: &str) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        let rule_name = if rule_id.starts_with("VibeGuard_") {
            rule_id.to_string()
        } else {
            format!("VibeGuard_{rule_id}")
        };
        let args = vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "delete".to_string(),
            "rule".to_string(),
            format!("name={rule_name}"),
        ];
        run_netsh_with_elevation(args)?;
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
        let args = vec![
            "advfirewall".to_string(),
            "set".to_string(),
            "allprofiles".to_string(),
            "firewallpolicy".to_string(),
            format!("blockinbound,{policy}"),
        ];
        run_netsh_with_elevation(args)?;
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
