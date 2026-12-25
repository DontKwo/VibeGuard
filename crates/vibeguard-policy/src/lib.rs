//! Persistent state, profiles, quarantine, snapshots, and export helpers for VibeGuard.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vibeguard_core::types::ScanReport;

/// Security profile presets matching user-facing environment modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    Normal,
    PublicWifi,
    Lockdown,
}

/// Network transport scope for blocking rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMedium {
    All,
    Wifi,
    Wired,
    MobileData,
}

/// Persistent rule or timer entry stored in SQLite for crash/reboot reconciliation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimedRuleRecord {
    pub id: String,
    pub kind: String,
    pub target: String,
    pub action: String,
    pub medium: NetworkMedium,
    pub expires_at_unix: Option<i64>,
    pub active: bool,
    pub note: String,
}

/// Persisted per-application always-sandbox rule and wrapper configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxAppRule {
    pub id: String,
    #[serde(default)]
    pub group_name: String,
    pub app_name: String,
    pub executable_path: String,
    pub preset: String,
    pub allow_network: bool,
    pub allow_camera_mic: bool,
    pub allow_clipboard: bool,
    pub allow_child_processes: bool,
    #[serde(default)]
    pub allow_devices: bool,
    pub memory_limit_mb: u64,
    pub time_limit_secs: Option<u64>,
    pub shared_folder: Option<String>,
    pub wrapper_path: Option<String>,
    pub desktop_shortcut_path: Option<String>,
    pub ifeo_intercept_enabled: bool,
    pub enabled: bool,
}

/// Quarantine vault record tracking original path and SHA-256 hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub vault_path: String,
    pub sha256: String,
    pub quarantined_at_unix: i64,
    pub reason: String,
}

/// Snapshot diff entry comparing before/after installer filesystem and startup state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub added_files: Vec<String>,
    pub modified_files: Vec<String>,
    pub removed_files: Vec<String>,
    pub added_startup_entries: Vec<String>,
}

/// Cached SQLite policy store satisfying persistent rule and quarantine tracking.
pub struct PolicyStore {
    conn: Mutex<Connection>,
}

impl PolicyStore {
    /// Opens or initializes the SQLite WAL ledger at `db_path`.
    pub fn open(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let conn = Connection::open(db_path).map_err(|err| err.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS rules (
               id TEXT PRIMARY KEY,
               kind TEXT NOT NULL,
               target TEXT NOT NULL,
               action TEXT NOT NULL,
               medium TEXT NOT NULL,
               expires_at_unix INTEGER,
               active INTEGER NOT NULL,
               note TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS quarantine (
               id TEXT PRIMARY KEY,
               original_path TEXT NOT NULL,
               vault_path TEXT NOT NULL,
               sha256 TEXT NOT NULL,
               quarantined_at_unix INTEGER NOT NULL,
               reason TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS app_signers (
               package_id TEXT PRIMARY KEY,
               signer_sha256 TEXT NOT NULL,
               updated_at_unix INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS settings (
               key TEXT PRIMARY KEY,
               value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sandbox_apps (
               id TEXT PRIMARY KEY,
               group_name TEXT NOT NULL DEFAULT '',
               app_name TEXT NOT NULL,
               executable_path TEXT NOT NULL,
               preset TEXT NOT NULL,
               allow_network INTEGER NOT NULL,
               allow_camera_mic INTEGER NOT NULL,
               allow_clipboard INTEGER NOT NULL,
               allow_child_processes INTEGER NOT NULL,
               allow_devices INTEGER NOT NULL DEFAULT 0,
               memory_limit_mb INTEGER NOT NULL,
               time_limit_secs INTEGER,
               shared_folder TEXT,
               wrapper_path TEXT,
               desktop_shortcut_path TEXT,
               ifeo_intercept_enabled INTEGER NOT NULL,
               enabled INTEGER NOT NULL
             );",
        )
        .map_err(|err| err.to_string())?;
        let _ = conn.execute("ALTER TABLE sandbox_apps ADD COLUMN group_name TEXT NOT NULL DEFAULT ''", []);
        let _ = conn.execute("ALTER TABLE sandbox_apps ADD COLUMN allow_devices INTEGER NOT NULL DEFAULT 0", []);
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Saves or replaces a timed rule or block entry.
    pub fn upsert_rule(&self, rule: &TimedRuleRecord) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        let medium_json = serde_json::to_string(&rule.medium).map_err(|err| err.to_string())?;
        conn.execute(
            "INSERT INTO rules (id, kind, target, action, medium, expires_at_unix, active, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               kind=excluded.kind, target=excluded.target, action=excluded.action,
               medium=excluded.medium, expires_at_unix=excluded.expires_at_unix,
               active=excluded.active, note=excluded.note",
            params![
                rule.id,
                rule.kind,
                rule.target,
                rule.action,
                medium_json,
                rule.expires_at_unix,
                i32::from(rule.active),
                rule.note
            ],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    /// Lists all active rules and partitions expired vs still-valid timers at `now_unix`.
    pub fn reconcile_rules(&self, now_unix: i64) -> Result<(Vec<TimedRuleRecord>, Vec<TimedRuleRecord>), String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        let mut stmt = conn
            .prepare("SELECT id, kind, target, action, medium, expires_at_unix, active, note FROM rules WHERE active = 1")
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                let medium_raw: String = row.get(4)?;
                let medium: NetworkMedium =
                    serde_json::from_str(&medium_raw).unwrap_or(NetworkMedium::All);
                Ok(TimedRuleRecord {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    target: row.get(2)?,
                    action: row.get(3)?,
                    medium,
                    expires_at_unix: row.get(5)?,
                    active: row.get::<_, i32>(6)? != 0,
                    note: row.get(7)?,
                })
            })
            .map_err(|err| err.to_string())?;

        let mut active_rules = Vec::new();
        let mut expired_rules = Vec::new();
        for item in rows {
            let rule = item.map_err(|err| err.to_string())?;
            if let Some(exp) = rule.expires_at_unix
                && exp <= now_unix
            {
                expired_rules.push(rule);
            } else {
                active_rules.push(rule);
            }
        }
        drop(stmt);

        for expired in &expired_rules {
            conn.execute("UPDATE rules SET active = 0 WHERE id = ?1", params![expired.id])
                .map_err(|err| err.to_string())?;
        }
        Ok((active_rules, expired_rules))
    }

    /// Deactivates all active rules ("Undo all" / Recovery Mode).
    pub fn clear_all_rules(&self) -> Result<usize, String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        let updated = conn
            .execute("UPDATE rules SET active = 0 WHERE active = 1", [])
            .map_err(|err| err.to_string())?;
        Ok(updated)
    }

    /// Records a quarantined file entry.
    pub fn record_quarantine(&self, rec: &QuarantineRecord) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO quarantine (id, original_path, vault_path, sha256, quarantined_at_unix, reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.id,
                rec.original_path,
                rec.vault_path,
                rec.sha256,
                rec.quarantined_at_unix,
                rec.reason
            ],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    /// Lists quarantined items.
    pub fn list_quarantine(&self) -> Result<Vec<QuarantineRecord>, String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        let mut stmt = conn
            .prepare("SELECT id, original_path, vault_path, sha256, quarantined_at_unix, reason FROM quarantine ORDER BY quarantined_at_unix DESC")
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok(QuarantineRecord {
                    id: row.get(0)?,
                    original_path: row.get(1)?,
                    vault_path: row.get(2)?,
                    sha256: row.get(3)?,
                    quarantined_at_unix: row.get(4)?,
                    reason: row.get(5)?,
                })
            })
            .map_err(|err| err.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| err.to_string())?);
        }
        Ok(out)
    }

    /// Deletes a quarantine record after restoration.
    pub fn remove_quarantine(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        conn.execute("DELETE FROM quarantine WHERE id = ?1", params![id])
            .map_err(|err| err.to_string())?;
        Ok(())
    }

    /// Reads an arbitrary setting value from SQLite.
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        let mut stmt = conn
            .prepare("SELECT value FROM settings WHERE key = ?1")
            .map_err(|err| err.to_string())?;
        let mut rows = stmt.query(params![key]).map_err(|err| err.to_string())?;
        if let Some(row) = rows.next().map_err(|err| err.to_string())? {
            let setting_value: String = row.get(0).map_err(|err| err.to_string())?;
            return Ok(Some(setting_value));
        }
        Ok(None)
    }

    /// Persists an arbitrary setting value in SQLite.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        if value.trim().is_empty() {
            conn.execute("DELETE FROM settings WHERE key = ?1", params![key])
                .map_err(|err| err.to_string())?;
        } else {
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
                params![key, value.trim()],
            )
            .map_err(|err| err.to_string())?;
        }
        Ok(())
    }

    /// Saves or updates an always-sandbox app rule and its wrapper metadata.
    pub fn upsert_sandbox_app(&self, rule: &SandboxAppRule) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        conn.execute(
            "INSERT INTO sandbox_apps (
               id, group_name, app_name, executable_path, preset, allow_network, allow_camera_mic,
               allow_clipboard, allow_child_processes, allow_devices, memory_limit_mb, time_limit_secs,
               shared_folder, wrapper_path, desktop_shortcut_path, ifeo_intercept_enabled, enabled
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT(id) DO UPDATE SET
               group_name=excluded.group_name,
               app_name=excluded.app_name,
               executable_path=excluded.executable_path,
               preset=excluded.preset,
               allow_network=excluded.allow_network,
               allow_camera_mic=excluded.allow_camera_mic,
               allow_clipboard=excluded.allow_clipboard,
               allow_child_processes=excluded.allow_child_processes,
               allow_devices=excluded.allow_devices,
               memory_limit_mb=excluded.memory_limit_mb,
               time_limit_secs=excluded.time_limit_secs,
               shared_folder=excluded.shared_folder,
               wrapper_path=excluded.wrapper_path,
               desktop_shortcut_path=excluded.desktop_shortcut_path,
               ifeo_intercept_enabled=excluded.ifeo_intercept_enabled,
               enabled=excluded.enabled",
            params![
                rule.id,
                rule.group_name,
                rule.app_name,
                rule.executable_path,
                rule.preset,
                i32::from(rule.allow_network),
                i32::from(rule.allow_camera_mic),
                i32::from(rule.allow_clipboard),
                i32::from(rule.allow_child_processes),
                i32::from(rule.allow_devices),
                rule.memory_limit_mb as i64,
                rule.time_limit_secs.map(|v| v as i64),
                rule.shared_folder,
                rule.wrapper_path,
                rule.desktop_shortcut_path,
                i32::from(rule.ifeo_intercept_enabled),
                i32::from(rule.enabled),
            ],
        )
        .map_err(|err| err.to_string())?;
        Ok(())
    }

    /// Lists all configured always-sandbox app rules.
    pub fn list_sandbox_apps(&self) -> Result<Vec<SandboxAppRule>, String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, group_name, app_name, executable_path, preset, allow_network, allow_camera_mic,
                        allow_clipboard, allow_child_processes, allow_devices, memory_limit_mb, time_limit_secs,
                        shared_folder, wrapper_path, desktop_shortcut_path, ifeo_intercept_enabled, enabled
                 FROM sandbox_apps ORDER BY group_name ASC, app_name ASC",
            )
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map([], |row| {
                Ok(SandboxAppRule {
                    id: row.get(0)?,
                    group_name: row.get(1)?,
                    app_name: row.get(2)?,
                    executable_path: row.get(3)?,
                    preset: row.get(4)?,
                    allow_network: row.get::<_, i32>(5)? != 0,
                    allow_camera_mic: row.get::<_, i32>(6)? != 0,
                    allow_clipboard: row.get::<_, i32>(7)? != 0,
                    allow_child_processes: row.get::<_, i32>(8)? != 0,
                    allow_devices: row.get::<_, i32>(9)? != 0,
                    memory_limit_mb: row.get::<_, i64>(10)?.max(64) as u64,
                    time_limit_secs: row.get::<_, Option<i64>>(11)?.map(|limit_val| limit_val.max(1) as u64),
                    shared_folder: row.get(12)?,
                    wrapper_path: row.get(13)?,
                    desktop_shortcut_path: row.get(14)?,
                    ifeo_intercept_enabled: row.get::<_, i32>(15)? != 0,
                    enabled: row.get::<_, i32>(16)? != 0,
                })
            })
            .map_err(|err| err.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| err.to_string())?);
        }
        Ok(out)
    }

    /// Removes a configured always-sandbox app rule.
    pub fn remove_sandbox_app(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        conn.execute("DELETE FROM sandbox_apps WHERE id = ?1", params![id])
            .map_err(|err| err.to_string())?;
        Ok(())
    }

    /// Lists active rule IDs matching `kind` for OS rule rollback.
    pub fn list_active_rule_ids(&self, kind: &str) -> Result<Vec<String>, String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        let mut stmt = conn
            .prepare("SELECT id FROM rules WHERE active = 1 AND kind = ?1")
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map(params![kind], |row| row.get(0))
            .map_err(|err| err.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| err.to_string())?);
        }
        Ok(out)
    }

    /// Lists all persisted rules matching `kind`.
    pub fn list_rules_by_kind(&self, kind: &str) -> Result<Vec<TimedRuleRecord>, String> {
        let conn = self.conn.lock().map_err(|err| err.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, target, action, medium, expires_at_unix, active, note
                 FROM rules WHERE kind = ?1 ORDER BY active DESC, id DESC",
            )
            .map_err(|err| err.to_string())?;
        let rows = stmt
            .query_map(params![kind], |row| {
                let medium_raw: String = row.get(4)?;
                let medium: NetworkMedium =
                    serde_json::from_str(&medium_raw).unwrap_or(NetworkMedium::All);
                Ok(TimedRuleRecord {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    target: row.get(2)?,
                    action: row.get(3)?,
                    medium,
                    expires_at_unix: row.get(5)?,
                    active: row.get::<_, i32>(6)? != 0,
                    note: row.get(7)?,
                })
            })
            .map_err(|err| err.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| err.to_string())?);
        }
        Ok(out)
    }
}

/// Computes a diff between two filesystem+startup snapshots for before/after installer reporting.
pub fn diff_snapshots(
    before_files: &BTreeMap<String, String>,
    after_files: &BTreeMap<String, String>,
    before_startup: &[String],
    after_startup: &[String],
) -> SnapshotDiff {
    let mut added_files = Vec::new();
    let mut modified_files = Vec::new();
    let mut removed_files = Vec::new();

    for (path, hash) in after_files {
        match before_files.get(path) {
            None => added_files.push(path.clone()),
            Some(prev_hash) if prev_hash != hash => modified_files.push(path.clone()),
            Some(_) => {}
        }
    }
    for path in before_files.keys() {
        if !after_files.contains_key(path) {
            removed_files.push(path.clone());
        }
    }
    let added_startup_entries = after_startup
        .iter()
        .filter(|item| !before_startup.contains(item))
        .cloned()
        .collect();

    SnapshotDiff {
        added_files,
        modified_files,
        removed_files,
        added_startup_entries,
    }
}

/// Verifies at least one enabled admin account remains before disabling or restricting an admin user.
pub fn can_restrict_admin_account(enabled_admins: &[String], target_account: &str) -> bool {
    let remaining = enabled_admins
        .iter()
        .filter(|acct| !acct.eq_ignore_ascii_case(target_account))
        .count();
    remaining >= 1
}

/// Wraps bytes with deterministic non-executable vault framing so quarantined files cannot execute on click.
pub fn encode_quarantine_blob(raw: &[u8]) -> Vec<u8> {
    const KEY: &[u8] = b"VG-QUARANTINE-VAULT-V1";
    let mut out = Vec::with_capacity(KEY.len() + raw.len());
    out.extend_from_slice(KEY);
    for (idx, &byte) in raw.iter().enumerate() {
        out.push(byte ^ KEY[idx % KEY.len()]);
    }
    out
}

/// Restores bytes from quarantine vault framing.
pub fn decode_quarantine_blob(blob: &[u8]) -> Result<Vec<u8>, String> {
    const KEY: &[u8] = b"VG-QUARANTINE-VAULT-V1";
    if !blob.starts_with(KEY) {
        return Err("Invalid quarantine vault header.".to_string());
    }
    let payload = &blob[KEY.len()..];
    let mut out = Vec::with_capacity(payload.len());
    for (idx, &byte) in payload.iter().enumerate() {
        out.push(byte ^ KEY[idx % KEY.len()]);
    }
    Ok(out)
}

/// Exports a scan report as clean Markdown for sharing or auditing.
pub fn export_report_markdown(report: &ScanReport) -> String {
    let mut lines = vec![
        format!("# VibeGuard Scan Report: {}", report.target_name),
        String::new(),
        format!("- **Verdict:** {}", report.verdict.label()),
        format!("- **Detected Type:** {:?}", report.detected_type),
        format!("- **Size:** {} bytes", report.size_bytes),
        format!("- **SHA-256:** `{}`", report.sha256),
        format!("- **BLAKE3:** `{}`", report.blake3),
        String::new(),
        "## Reasons".to_string(),
    ];
    for reason in &report.reasons {
        lines.push(format!("- {reason}"));
    }
    if !report.findings.is_empty() {
        lines.push(String::new());
        lines.push("## Findings".to_string());
        for finding in &report.findings {
            lines.push(format!(
                "- [{:?}] **{}** (`{}`): {}",
                finding.severity, finding.title, finding.path, finding.detail
            ));
        }
    }
    lines.join("\n")
}

/// Computes SHA-256 hex digest of a file on disk safely.
pub fn hash_file_sha256(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Resolves default platform data directory without hardcoded user paths.
pub fn default_state_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("XDG_DATA_HOME"))
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("VibeGuard")
}
