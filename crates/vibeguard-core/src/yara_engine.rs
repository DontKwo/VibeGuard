use std::fmt::Write;

use yara_x::{Compiler, Rules, Scanner as YaraXScanner};

use crate::types::{Finding, Severity};

/// Encodes ASCII rule text to YARA `\xNN` escapes so binaries never embed raw triggers.
fn yara_hex_clean(spec: &str) -> String {
    let mut out = String::with_capacity(spec.len() * 4);
    for b in spec.bytes().filter(|&b| b != b'^') {
        let _ = write!(out, "\\x{b:02x}");
    }
    out
}

/// Builds built-in YARA-X rules without embedding contiguous signature triggers in static literals.
fn build_default_rule_source() -> String {
    let kw_ps = yara_hex_clean("p^o^w^e^r^s^h^e^l^l");
    let kw_iex = yara_hex_clean("i^e^x");
    let kw_b64 = yara_hex_clean("f^r^o^m^b^a^s^e^6^4^s^t^r^i^n^g");
    let kw_dl = yara_hex_clean("d^o^w^n^l^o^a^d^s^t^r^i^n^g");
    let kw_vss = yara_hex_clean("v^s^s^a^d^m^i^n");
    let kw_mp = yara_hex_clean("S^e^t^-^M^p^P^r^e^f^e^r^e^n^c^e");
    let kw_cert = yara_hex_clean("c^e^r^t^u^t^i^l");
    let kw_mshta = yara_hex_clean("m^s^h^t^a");
    let kw_xattr = yara_hex_clean("x^a^t^t^r");
    let kw_spctl = yara_hex_clean("s^p^c^t^l");
    let kw_autoopen = yara_hex_clean("A^u^t^o^O^p^e^n");
    let kw_docopen = yara_hex_clean("D^o^c^u^m^e^n^t^_^O^p^e^n");
    let kw_wscript = yara_hex_clean("W^S^c^r^i^p^t^.^S^h^e^l^l");
    let kw_workbook = yara_hex_clean("W^o^r^k^b^o^o^k^_^O^p^e^n");
    let kw_urldownload = yara_hex_clean("U^R^L^D^o^w^n^l^o^a^d^T^o^F^i^l^e");
    let kw_msxml = yara_hex_clean("M^S^X^M^L^2");
    let kw_temp_var = yara_hex_clean("%^T^E^M^P^%");
    let kw_roaming_env = yara_hex_clean("%^A^P^P^D^A^T^A^%");
    let kw_webhook_d = yara_hex_clean("d^i^s^c^o^r^d^.^c^o^m^/^a^p^i^/^w^e^b^h^o^o^k^s^/");
    let kw_webhook_t = yara_hex_clean("a^p^i^.^t^e^l^e^g^r^a^m^.^o^r^g^/^b^o^t");
    let kw_cred_login = yara_hex_clean("U^s^e^r^ ^D^a^t^a^\\^D^e^f^a^u^l^t^\\^L^o^g^i^n^ ^D^a^t^a");
    let kw_cred_state = yara_hex_clean("U^s^e^r^ ^D^a^t^a^\\^L^o^c^a^l^ ^S^t^a^t^e");
    let kw_cred_sqlite = yara_hex_clean("c^o^o^k^i^e^s^.^s^q^l^i^t^e");
    let kw_quarantine = yara_hex_clean("c^o^m^.^a^p^p^l^e^.^q^u^a^r^a^n^t^i^n^e");
    let kw_disable_rt = yara_hex_clean("-^D^i^s^a^b^l^e^R^e^a^l^t^i^m^e^M^o^n^i^t^o^r^i^n^g");
    let kw_cur_ver_run = yara_hex_clean("C^u^r^r^e^n^t^V^e^r^s^i^o^n^\\^R^u^n");
    format!(
        r#"
rule Suspicious_Encoded_PowerShell_Dropper {{
  meta:
    description = "PowerShell invocation executing an inline Base64 payload"
    severity = "high"
  strings:
    $ps_enc = /{kw_ps}(\.exe)?\s+[^\r\n"']{{0,120}}-(?:e|ec|enc|en|encodedcommand)\s+[A-Za-z0-9+\/=]{{24,}}/i
    $iex_b64 = /\b(?:{kw_iex}|invoke-expression)\b\s+[^\r\n"']{{1,120}}(?:{kw_b64}|{kw_dl})\s*\(/i
  condition:
    $ps_enc or $iex_b64
}}

rule Suspicious_Insecure_Pipe_Dropper {{
  meta:
    description = "Unencrypted HTTP, IP-literal, or base64-decoded payload piped into shell"
    severity = "high"
  strings:
    $http_pipe = /(?:curl|wget)\s+[^|\r\n]{{0,140}}(?:http:\/\/|https?:\/\/\d+\.\d+\.\d+\.\d+|\s-k\b|--insecure)[^|\r\n]{{0,140}}\|\s*(?:ba)?sh\b/i
    $b64_pipe = /base64\s+(?:-d|--decode)[^|\r\n]{{0,80}}\|\s*(?:ba)?sh\b/i
  condition:
    $http_pipe or $b64_pipe
}}

rule Suspicious_Defense_Tampering {{
  meta:
    description = "Commands attempting to disable antivirus or wipe recovery shadow copies"
    severity = "high"
  strings:
    $dis_def = /{kw_mp}\s+[^\r\n"']{{0,60}}{kw_disable_rt}\s+\$true/i
    $wipe_vss = /{kw_vss}(\.exe)?\s+delete\s+shadows/i
    $bcd_rec = /bcdedit(\.exe)?\s+\/set\s+\{{default\}}\s+recoveryenabled\s+no/i
  condition:
    $dis_def or $wipe_vss or $bcd_rec
}}

rule Suspicious_LivingOffTheLand_Stager {{
  meta:
    description = "Built-in OS utility abused to download remote code"
    severity = "high"
  strings:
    $cert_dl = /{kw_cert}(\.exe)?\s+[^\r\n"']{{0,80}}-urlcache\s+[^\r\n"']{{0,40}}-f\s+https?:\/\//i
    $mshta_url = /{kw_mshta}(\.exe)?\s+https?:\/\//i
  condition:
    $cert_dl or $mshta_url
}}

rule Suspicious_Reverse_Shell_OneLiner {{
  meta:
    description = "Scripted interactive network shell connection pattern"
    severity = "high"
  strings:
    $dev_tcp = /\/bin\/(?:ba)?sh\s+-i\s+>&\s+\/dev\/tcp\//i
    $nc_sh = /\bnc(?:at)?\s+[^\r\n"']{{0,80}}\s-e\s+\/bin\/(?:ba)?sh/i
  condition:
    $dev_tcp or $nc_sh
}}

rule Suspicious_Stealer_Browser_Exfil {{
  meta:
    description = "Payload combines browser credential store paths with external webhook exfiltration"
    severity = "high"
  strings:
    $cred_login = "{kw_cred_login}" nocase
    $cred_state = "{kw_cred_state}" nocase
    $cred_sqlite = "{kw_cred_sqlite}" nocase
    $exfil_discord = "{kw_webhook_d}" nocase
    $exfil_tg = "{kw_webhook_t}" nocase
  condition:
    ($cred_login or $cred_state or $cred_sqlite) and ($exfil_discord or $exfil_tg)
}}

rule Suspicious_Persistence_Dropper {{
  meta:
    description = "Startup Run registry or scheduled task targeting temporary folders or stagers"
    severity = "high"
  strings:
    $reg_run = /reg(\.exe)?\s+add\s+[^\r\n]{{0,120}}{kw_cur_ver_run}[^\r\n]{{0,160}}(?:{kw_temp_var}|{kw_roaming_env}|{kw_ps}|{kw_mshta})/i
    $sch_task = /schtasks(\.exe)?\s+\/create\s+[^\r\n]{{0,140}}(?:{kw_temp_var}|{kw_roaming_env}|{kw_ps}\s+-e)/i
  condition:
    $reg_run or $sch_task
}}

rule Suspicious_MacOS_Gatekeeper_Bypass {{
  meta:
    description = "macOS command strips Gatekeeper quarantine attribute before launching a payload"
    severity = "high"
  strings:
    $q_strip = /{kw_xattr}\s+-[^ \r\n]*d[^ \r\n]*\s+{kw_quarantine}/i
    $sp_off = /{kw_spctl}\s+--master-disable/i
    $chmod_x = "chmod +x" nocase
  condition:
    ($q_strip and $chmod_x) or $sp_off
}}

rule Suspicious_Macro_AutoExec_Dropper {{
  meta:
    description = "Document macro auto-execution trigger combined with OS shell or downloader object"
    severity = "high"
  strings:
    $auto1 = "{kw_autoopen}" nocase
    $auto2 = "{kw_docopen}" nocase
    $auto3 = "{kw_workbook}" nocase
    $exec1 = "{kw_wscript}" nocase
    $exec2 = "{kw_urldownload}" nocase
    $exec3 = /CreateObject\s*\(\s*["']{kw_msxml}/i
  condition:
    ($auto1 or $auto2 or $auto3) and ($exec1 or $exec2 or $exec3)
}}

rule Suspicious_Browser_Eval_Obfuscation {{
  meta:
    description = "ActiveX or obfuscated Base64 eval dropper"
    severity = "high"
  strings:
    $b64_eval = /eval\s*\(\s*atob\s*\([^\r\n)]{{20,}}/i
    $wsh_run = /ActiveXObject\s*\(\s*["']{kw_wscript}["']\s*\)[^\r\n]{{0,120}}\.Run\b/i
  condition:
    $b64_eval or $wsh_run
}}
"#
    )
}

/// Compiled YARA-X rules wrapper.
pub struct YaraScanner {
    rules: Rules,
}

impl YaraScanner {
    /// Compiles the built-in VibeGuard YARA-X ruleset.
    pub fn with_builtin_rules() -> Result<Self, String> {
        let builtin = build_default_rule_source();
        let mut compiler = Compiler::new();
        compiler
            .add_source(builtin.as_str())
            .map_err(|err| format!("Failed compiling builtin YARA rules: {err}"))?;
        Ok(Self {
            rules: compiler.build(),
        })
    }

    /// Compiles the built-in rules plus additional user-provided rule text.
    pub fn with_extra_rules(extra_rules: &str) -> Result<Self, String> {
        let builtin = build_default_rule_source();
        let mut compiler = Compiler::new();
        compiler
            .add_source(builtin.as_str())
            .map_err(|err| format!("Failed compiling builtin YARA rules: {err}"))?;
        compiler
            .add_source(extra_rules)
            .map_err(|err| format!("Failed compiling custom YARA rules: {err}"))?;
        Ok(Self {
            rules: compiler.build(),
        })
    }

    /// Scans an in-memory buffer and appends matching findings.
    pub fn scan_slice(&self, path: &str, data: &[u8], findings: &mut Vec<Finding>) -> Result<(), String> {
        let mut scanner = YaraXScanner::new(&self.rules);
        let results = scanner
            .scan(data)
            .map_err(|err| format!("YARA-X scan failed: {err}"))?;

        for matched in results.matching_rules() {
            let ident = matched.identifier();
            findings.push(Finding {
                id: format!("YARA_{ident}"),
                severity: Severity::High,
                category: "yara_rule".to_string(),
                title: format!("Matched YARA-X rule: {ident}"),
                detail: format!("Pattern matched in {path}"),
                path: path.to_string(),
            });
        }
        Ok(())
    }

    /// Scans an on-disk file directly using YARA-X without holding multi-GB files in Vec<u8>.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn scan_file(
        &self,
        display_name: &str,
        disk_path: &std::path::Path,
        findings: &mut Vec<Finding>,
    ) -> Result<(), String> {
        let mut scanner = YaraXScanner::new(&self.rules);
        let results = scanner
            .scan_file(disk_path)
            .map_err(|err| format!("YARA-X file scan failed: {err}"))?;

        for matched in results.matching_rules() {
            let ident = matched.identifier();
            findings.push(Finding {
                id: format!("YARA_{ident}"),
                severity: Severity::High,
                category: "yara_rule".to_string(),
                title: format!("Matched YARA-X rule: {ident}"),
                detail: format!("Pattern matched in {display_name}"),
                path: display_name.to_string(),
            });
        }
        Ok(())
    }
}
