use std::time::Duration;

use serde::{Deserialize, Serialize};
use ureq::Agent;

/// Structured secondary-review result from VirusTotal hash lookup (zero file uploads).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirusTotalReview {
    pub sha256: String,
    pub report_url: String,
    pub upload_url: String,
    pub status: String,
    pub malicious_count: u64,
    pub suspicious_count: u64,
    pub undetected_count: u64,
    pub harmless_count: u64,
    pub flagged_vendors: Vec<String>,
    pub meaningful_name: Option<String>,
    pub summary: String,
    pub instructions: String,
}

/// Encodes a URL into VirusTotal v3 base64url identifier with trailing `=` stripped.
pub fn virustotal_url_id(raw_url: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bytes = raw_url.trim().as_bytes();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut idx = 0usize;
    while idx < bytes.len() {
        let b0 = bytes[idx];
        let b1 = bytes.get(idx + 1).copied();
        let b2 = bytes.get(idx + 2).copied();

        out.push(TABLE[(b0 >> 2) as usize] as char);
        let idx1 = ((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4);
        out.push(TABLE[idx1 as usize] as char);
        if let Some(v1) = b1 {
            let idx2 = ((v1 & 0x0f) << 2) | (b2.unwrap_or(0) >> 6);
            out.push(TABLE[idx2 as usize] as char);
        }
        if let Some(v2) = b2 {
            let idx3 = v2 & 0x3f;
            out.push(TABLE[idx3 as usize] as char);
        }
        idx += 3;
    }
    out
}

/// Builds direct VirusTotal URLs for a SHA-256 file hash without making any network requests.
pub fn direct_virustotal_urls(sha256: &str) -> (String, String) {
    let clean = sha256.trim().to_ascii_lowercase();
    (
        format!("https://www.virustotal.com/gui/file/{clean}"),
        "https://www.virustotal.com/gui/".to_string(),
    )
}

/// Percent-encodes a raw string cleanly for URL query parameters.
fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for byte in raw.bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

/// Builds direct VirusTotal search/report URL for an arbitrary HTTP/HTTPS URL without network requests.
pub fn direct_virustotal_web_url(raw_url: &str) -> (String, String) {
    let clean_url = raw_url.trim();
    let encoded = encode_query_component(clean_url);
    (
        format!("https://www.virustotal.com/gui/search?query={encoded}"),
        "https://www.virustotal.com/gui/".to_string(),
    )
}

/// Performs an opt-in, hash-only VirusTotal v3 lookup for `sha256`. Never uploads files.
pub fn lookup_virustotal_hash(sha256: &str, api_key: Option<&str>) -> VirusTotalReview {
    let clean_hash = sha256.trim().to_ascii_lowercase();
    let (report_url, upload_url) = direct_virustotal_urls(&clean_hash);
    let instructions = "Open the direct VirusTotal link to review independent vendor results for this SHA-256. If VirusTotal shows no matches yet, you may manually drop the file on virustotal.com or enter a free VirusTotal API v3 key for one-click hash lookups (no file bytes are ever uploaded by VibeGuard).".to_string();

    if clean_hash.len() != 64 || !clean_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return VirusTotalReview {
            sha256: clean_hash,
            report_url,
            upload_url,
            status: "invalid_hash".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: None,
            summary: "Target hash is not a valid 64-character SHA-256 digest.".to_string(),
            instructions,
        };
    }

    let trimmed_key = api_key.map(str::trim).unwrap_or("");
    if trimmed_key.is_empty() {
        return VirusTotalReview {
            sha256: clean_hash,
            report_url,
            upload_url,
            status: "needs_api_key".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: None,
            summary: "Add an optional free VirusTotal API v3 key to fetch vendor counts directly, or open the direct SHA-256 report link.".to_string(),
            instructions,
        };
    }

    let endpoint = format!("https://www.virustotal.com/api/v3/files/{clean_hash}");
    let config = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(12)))
        .http_status_as_error(false)
        .build();
    let agent: Agent = config.into();

    let response = match agent
        .get(&endpoint)
        .header("x-apikey", trimmed_key)
        .header("Accept", "application/json")
        .call()
    {
        Ok(res) => res,
        Err(err) => {
            return VirusTotalReview {
                sha256: clean_hash,
                report_url,
                upload_url,
                status: "error".to_string(),
                malicious_count: 0,
                suspicious_count: 0,
                undetected_count: 0,
                harmless_count: 0,
                flagged_vendors: Vec::new(),
                meaningful_name: None,
                summary: format!("Could not reach VirusTotal API: {err}"),
                instructions,
            };
        }
    };

    let code = response.status().as_u16();
    if code == 404 {
        return VirusTotalReview {
            sha256: clean_hash,
            report_url,
            upload_url,
            status: "not_found".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: None,
            summary: "No existing VirusTotal report exists for this SHA-256 hash yet.".to_string(),
            instructions: "Open the VirusTotal upload page if you choose to manually upload this file for a cloud scan.".to_string(),
        };
    }
    if code == 401 || code == 403 {
        return VirusTotalReview {
            sha256: clean_hash,
            report_url,
            upload_url,
            status: "auth_error".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: None,
            summary: "VirusTotal rejected the API key (HTTP 401/403). Verify your key or open the direct web link.".to_string(),
            instructions,
        };
    }
    if code == 429 {
        return VirusTotalReview {
            sha256: clean_hash,
            report_url,
            upload_url,
            status: "rate_limited".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: None,
            summary: "VirusTotal free API quota limit reached; open the direct link in your browser instead.".to_string(),
            instructions,
        };
    }
    if code >= 400 {
        return VirusTotalReview {
            sha256: clean_hash,
            report_url,
            upload_url,
            status: "error".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: None,
            summary: format!("VirusTotal API returned HTTP {code}."),
            instructions,
        };
    }

    let body_text = match response.into_body().read_to_string() {
        Ok(text) => text,
        Err(err) => {
            return VirusTotalReview {
                sha256: clean_hash,
                report_url,
                upload_url,
                status: "error".to_string(),
                malicious_count: 0,
                suspicious_count: 0,
                undetected_count: 0,
                harmless_count: 0,
                flagged_vendors: Vec::new(),
                meaningful_name: None,
                summary: format!("Failed reading VirusTotal response body: {err}"),
                instructions,
            };
        }
    };

    parse_virustotal_v3_response(&clean_hash, &report_url, &upload_url, &instructions, &body_text)
}

/// Looks up (or optionally submits with `submit_if_missing`) a URL on VirusTotal API v3.
pub fn lookup_virustotal_url(
    raw_url: &str,
    api_key: Option<&str>,
    submit_if_missing: bool,
) -> VirusTotalReview {
    let clean_url = raw_url.trim();
    let url_id = virustotal_url_id(clean_url);
    let (report_url, upload_url) = direct_virustotal_web_url(clean_url);
    let instructions = "Open the direct VirusTotal URL report to inspect domain and URL detections across security vendors. Adding a free VirusTotal API v3 key lets VibeGuard fetch vendor counts inline.".to_string();

    if !clean_url.to_ascii_lowercase().starts_with("http://")
        && !clean_url.to_ascii_lowercase().starts_with("https://")
    {
        return VirusTotalReview {
            sha256: url_id,
            report_url,
            upload_url,
            status: "invalid_url".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: Some(clean_url.to_string()),
            summary: "Target must start with http:// or https:// for VirusTotal URL lookup.".to_string(),
            instructions,
        };
    }

    let trimmed_key = api_key.map(str::trim).unwrap_or("");
    if trimmed_key.is_empty() {
        return VirusTotalReview {
            sha256: url_id,
            report_url,
            upload_url,
            status: "needs_api_key".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: Some(clean_url.to_string()),
            summary: "Open the generated VirusTotal URL report link directly, or add a free VirusTotal API v3 key to fetch vendor counts here.".to_string(),
            instructions,
        };
    }

    let endpoint = format!("https://www.virustotal.com/api/v3/urls/{url_id}");
    let config = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(12)))
        .http_status_as_error(false)
        .build();
    let agent: Agent = config.into();

    let response = match agent
        .get(&endpoint)
        .header("x-apikey", trimmed_key)
        .header("Accept", "application/json")
        .call()
    {
        Ok(res) => res,
        Err(err) => {
            return VirusTotalReview {
                sha256: url_id,
                report_url,
                upload_url,
                status: "error".to_string(),
                malicious_count: 0,
                suspicious_count: 0,
                undetected_count: 0,
                harmless_count: 0,
                flagged_vendors: Vec::new(),
                meaningful_name: Some(clean_url.to_string()),
                summary: format!("Could not reach VirusTotal URL API: {err}"),
                instructions,
            };
        }
    };

    let mut code = response.status().as_u16();
    let mut body_text = response.into_body().read_to_string().unwrap_or_default();

    if code == 404 && submit_if_missing {
        let submit_res = agent
            .post("https://www.virustotal.com/api/v3/urls")
            .header("x-apikey", trimmed_key)
            .header("Accept", "application/json")
            .send_form([("url", clean_url)]);
        if let Ok(sub) = submit_res
            && sub.status().as_u16() < 400
        {
            std::thread::sleep(Duration::from_millis(1200));
            if let Ok(poll_res) = agent
                .get(&endpoint)
                .header("x-apikey", trimmed_key)
                .header("Accept", "application/json")
                .call()
            {
                code = poll_res.status().as_u16();
                body_text = poll_res.into_body().read_to_string().unwrap_or_default();
            }
        }
    }

    if code == 404 {
        return VirusTotalReview {
            sha256: url_id,
            report_url,
            upload_url,
            status: "not_found".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: Some(clean_url.to_string()),
            summary: "No existing VirusTotal URL report yet. Submit URL to VirusTotal or open the URL scanner page.".to_string(),
            instructions,
        };
    }
    if code == 401 || code == 403 {
        return VirusTotalReview {
            sha256: url_id,
            report_url,
            upload_url,
            status: "auth_error".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: Some(clean_url.to_string()),
            summary: "VirusTotal rejected the API key (HTTP 401/403).".to_string(),
            instructions,
        };
    }
    if code == 429 {
        return VirusTotalReview {
            sha256: url_id,
            report_url,
            upload_url,
            status: "rate_limited".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: Some(clean_url.to_string()),
            summary: "VirusTotal free API quota limit reached; open the direct link in your browser instead.".to_string(),
            instructions,
        };
    }
    if code >= 400 {
        return VirusTotalReview {
            sha256: url_id,
            report_url,
            upload_url,
            status: "error".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: Some(clean_url.to_string()),
            summary: format!("VirusTotal URL API returned HTTP {code}."),
            instructions,
        };
    }

    let mut review = parse_virustotal_v3_response(&url_id, &report_url, &upload_url, &instructions, &body_text);
    if review.status == "ok"
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&body_text)
        && let Some(vt_id) = parsed["data"]["id"].as_str()
        && !vt_id.trim().is_empty()
    {
        review.report_url = format!("https://www.virustotal.com/gui/url/{}", vt_id.trim());
    }
    review
}

/// Parses VirusTotal API v3 `/files/{hash}` JSON into structured vendor verdict summary.
pub fn parse_virustotal_v3_response(
    clean_hash: &str,
    report_url: &str,
    upload_url: &str,
    instructions: &str,
    body_text: &str,
) -> VirusTotalReview {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(body_text) else {
        return VirusTotalReview {
            sha256: clean_hash.to_string(),
            report_url: report_url.to_string(),
            upload_url: upload_url.to_string(),
            status: "error".to_string(),
            malicious_count: 0,
            suspicious_count: 0,
            undetected_count: 0,
            harmless_count: 0,
            flagged_vendors: Vec::new(),
            meaningful_name: None,
            summary: "Unexpected JSON returned by VirusTotal API.".to_string(),
            instructions: instructions.to_string(),
        };
    };

    let attrs = &json["data"]["attributes"];
    let stats = &attrs["last_analysis_stats"];
    let malicious_count = stats["malicious"].as_u64().unwrap_or(0);
    let suspicious_count = stats["suspicious"].as_u64().unwrap_or(0);
    let undetected_count = stats["undetected"].as_u64().unwrap_or(0);
    let harmless_count = stats["harmless"].as_u64().unwrap_or(0);
    let meaningful_name = attrs["meaningful_name"].as_str().map(str::to_string);

    let mut flagged_vendors = Vec::new();
    if let Some(results) = attrs["last_analysis_results"].as_object() {
        for (vendor, entry) in results {
            let category = entry["category"].as_str().unwrap_or("");
            if matches!(category, "malicious" | "suspicious") {
                let engine_res = entry["result"].as_str().unwrap_or(category);
                flagged_vendors.push(format!("{vendor}: {engine_res}"));
                if flagged_vendors.len() >= 12 {
                    break;
                }
            }
        }
    }

    let total_engines = malicious_count + suspicious_count + undetected_count + harmless_count;
    let summary = if malicious_count > 0 || suspicious_count > 0 {
        format!(
            "{malicious_count} malicious, {suspicious_count} suspicious out of {total_engines} VirusTotal engines."
        )
    } else {
        format!(
            "0 malicious / 0 suspicious flags across {total_engines} VirusTotal engines."
        )
    };

    VirusTotalReview {
        sha256: clean_hash.to_string(),
        report_url: report_url.to_string(),
        upload_url: upload_url.to_string(),
        status: "ok".to_string(),
        malicious_count,
        suspicious_count,
        undetected_count,
        harmless_count,
        flagged_vendors,
        meaningful_name,
        summary,
        instructions: instructions.to_string(),
    }
}
