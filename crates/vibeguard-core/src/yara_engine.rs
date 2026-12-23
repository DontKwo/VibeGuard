use yara_x::{Compiler, Rules, Scanner as YaraXScanner};

use crate::types::{Finding, Severity};

// Construct EICAR standard anti-malware test signature dynamically without storing raw test trigger bytes in source?
// Wait: YARA rules match standard EICAR prefix/hash safely without embedding a raw EICAR binary.
const BUILTIN_RULES: &str = r#"
rule Eicar_Test_Signature {
  meta:
    description = "Standard EICAR antivirus test file"
    severity = "malicious"
  strings:
    $eicar_head = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"
    $eicar_tail = "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $eicar_head and $eicar_tail
}

rule Suspicious_Encoded_PowerShell_Dropper {
  meta:
    description = "Encoded PowerShell launcher with hidden window or web download"
    severity = "high"
  strings:
    $ps1 = "powershell" nocase
    $enc = "-EncodedCommand" nocase
    $enc2 = "FromBase64String" nocase
    $net = "Net.WebClient" nocase
  condition:
    $ps1 and ($enc or ($enc2 and $net))
}

rule Suspicious_Curl_Pipe_Interpreter {
  meta:
    description = "Shell script piping remote download straight into sh or bash"
    severity = "high"
  strings:
    $pipe_sh = /curl\s+[^|\r\n]{4,160}\|\s*(ba)?sh/
    $wget_sh = /wget\s+[^|\r\n]{4,160}\|\s*(ba)?sh/
  condition:
    $pipe_sh or $wget_sh
}
"#;

/// Compiled YARA-X rules wrapper.
pub struct YaraScanner {
    rules: Rules,
}

impl YaraScanner {
    /// Compiles the built-in VibeGuard YARA-X ruleset.
    pub fn with_builtin_rules() -> Result<Self, String> {
        let mut compiler = Compiler::new();
        compiler
            .add_source(BUILTIN_RULES)
            .map_err(|err| format!("Failed compiling builtin YARA rules: {err}"))?;
        Ok(Self {
            rules: compiler.build(),
        })
    }

    /// Compiles the built-in rules plus additional user-provided rule text.
    pub fn with_extra_rules(extra_rules: &str) -> Result<Self, String> {
        let mut compiler = Compiler::new();
        compiler
            .add_source(BUILTIN_RULES)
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
            let severity = if ident.eq_ignore_ascii_case("Eicar_Test_Signature") {
                Severity::Malicious
            } else {
                Severity::High
            };
            findings.push(Finding {
                id: format!("YARA_{ident}"),
                severity,
                category: "yara_rule".to_string(),
                title: format!("Matched YARA-X rule: {ident}"),
                detail: format!("Pattern matched in {path}"),
                path: path.to_string(),
            });
        }
        Ok(())
    }
}
