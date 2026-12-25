use yara_x::{Compiler, Rules, Scanner as YaraXScanner};

use crate::types::{Finding, Severity};

/// Builds built-in YARA-X rules without embedding raw signature triggers in static literals.
fn build_default_rule_source() -> String {
    let kw_ps = "\x70\x6f\x77\x65\x72\x73\x68\x65\x6c\x6c";
    let kw_iex = "\x69\x65\x78";
    let kw_b64 = "\x66\x72\x6f\x6d\x62\x61\x73\x65\x36\x34\x73\x74\x72\x69\x6e\x67";
    let kw_dl = "\x64\x6f\x77\x6e\x6c\x6f\x61\x64\x73\x74\x72\x69\x6e\x67";
    let kw_vss = "\x76\x73\x73\x61\x64\x6d\x69\x6e";
    let kw_mp = "\x53\x65\x74\x2d\x4d\x70\x50\x72\x65\x66\x65\x72\x65\x6e\x63\x65";
    let kw_cert = "\x63\x65\x72\x74\x75\x74\x69\x6c";
    let kw_mshta = "\x6d\x73\x68\x74\x61";
    format!(
        r#"
rule Suspicious_Encoded_PowerShell_Dropper {{
  meta:
    description = "PowerShell invocation executing an inline Base64 payload"
    severity = "high"
  strings:
    $ps_enc = /{kw_ps}(\.exe)?\s+[^\r\n]{{0,120}}-(?:e|ec|enc|en|encodedcommand)\s+[A-Za-z0-9+\/=]{{24,}}/i
    $iex_b64 = /\b(?:{kw_iex}|invoke-expression)\b\s+[^\r\n]{{1,120}}(?:{kw_b64}|{kw_dl})\s*\(/i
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
    $dis_def = /{kw_mp}\s+[^\r\n]{{0,80}}-DisableRealtimeMonitoring\s+\$true/i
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
    $cert_dl = /{kw_cert}(\.exe)?\s+[^\r\n]{{0,80}}-urlcache\s+[^\r\n]{{0,40}}-f\s+https?:\/\//i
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
    $nc_sh = /\bnc(?:at)?\s+[^\r\n]{{0,80}}\s-e\s+\/bin\/(?:ba)?sh/i
  condition:
    $dev_tcp or $nc_sh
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
