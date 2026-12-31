use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ureq::Agent;

const FILE_UPLOAD_ENDPOINT: &str = "https://www.virustotal.com/api/v3/files";
const FILE_UPLOAD_PAGE: &str = concat!("https://www.virustotal.com/gui/", "home/upload");
const URL_SCAN_PAGE: &str = concat!("https://www.virustotal.com/gui/", "home/url");
const MAX_FILE_UPLOAD_BYTES: usize = 32_000_000;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VirusTotalUploadInput {
    Disk { path: String, sha256: String },
    Bytes { name: String, bytes: Vec<u8>, sha256: Option<String> },
}

#[derive(Debug, Serialize)]
pub struct VirusTotalSubmission {
    pub report_url: String,
}

fn read_upload_file(path: &Path) -> Result<(String, Vec<u8>), String> {
    let resolved = crate::resolve::resolve_scan_target(path)?;
    let path = resolved.resolved_path;
    let metadata = path.metadata().map_err(|err| format!("Cannot inspect file: {err}"))?;
    if !metadata.is_file() {
        return Err("Select a regular file or prepare the folder as a ZIP first.".to_string());
    }
    if metadata.len() > MAX_FILE_UPLOAD_BYTES as u64 {
        return Err("In-app uploads are limited to 32 MB. Use the VirusTotal website for larger files.".to_string());
    }
    let file = File::open(&path).map_err(|err| format!("Cannot open file: {err}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_UPLOAD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("Cannot read file: {err}"))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    Ok((name, bytes))
}

fn prepare_upload(input: VirusTotalUploadInput) -> Result<(String, String, Vec<u8>), String> {
    let (name, bytes, expected_hash) = match input {
        VirusTotalUploadInput::Disk { path, sha256 } => {
            let (name, bytes) = read_upload_file(Path::new(&path))?;
            (name, bytes, Some(sha256))
        }
        VirusTotalUploadInput::Bytes { name, bytes, sha256 } => (name, bytes, sha256),
    };
    if bytes.is_empty() || bytes.len() > MAX_FILE_UPLOAD_BYTES {
        return Err("In-app uploads require a nonempty file no larger than 32 MB.".to_string());
    }
    let hash = hex::encode(Sha256::digest(&bytes));
    if expected_hash.is_some_and(|expected| !hash.eq_ignore_ascii_case(&expected)) {
        return Err("The file differs from the scanned bytes. Scan it again before uploading.".to_string());
    }
    let name: String = name.chars().take(160).map(|ch| {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') { ch } else { '_' }
    }).collect();
    Ok((if name.is_empty() { "vibeguard-file".to_string() } else { name }, hash, bytes))
}

fn multipart_file(name: &str, hash: &str, bytes: &[u8]) -> Result<(String, Vec<u8>), String> {
    let boundary = format!("VibeGuard{}", &hash[..48]);
    let delimiter = format!("\r\n--{boundary}");
    if bytes.windows(delimiter.len()).any(|window| window == delimiter.as_bytes()) {
        return Err("Cannot encode this file for upload.".to_string());
    }
    let content_type = format!("multipart/form-data; boundary={boundary}");
    let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes();
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("{delimiter}--\r\n").as_bytes());
    Ok((content_type, body))
}

pub fn submit_virustotal_file(input: VirusTotalUploadInput, api_key: &str) -> Result<VirusTotalSubmission, String> {
    let key = api_key.trim();
    if key.is_empty() {
        return Err("Add a VirusTotal API key or upload manually on the VirusTotal website.".to_string());
    }
    let (name, hash, bytes) = prepare_upload(input)?;
    let (content_type, body) = multipart_file(&name, &hash, &bytes)?;
    let agent: Agent = Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build()
        .into();
    send_upload(&agent, FILE_UPLOAD_ENDPOINT, key, &content_type, &body, &hash)
}

fn send_upload(
    agent: &Agent, endpoint: &str, key: &str, content_type: &str, body: &[u8], hash: &str,
) -> Result<VirusTotalSubmission, String> {
    let response = agent.post(endpoint)
        .header("x-apikey", key)
        .header("Content-Type", content_type)
        .header("Accept", "application/json")
        .send(body)
        .map_err(|_| "VirusTotal did not confirm the upload. Check the file report before retrying.".to_string())?;
    match response.status().as_u16() {
        200..=299 => {}
        401 | 403 => return Err("VirusTotal rejected the API key or denied the upload.".to_string()),
        429 => return Err("VirusTotal API quota reached. Try later or upload on the website.".to_string()),
        code => return Err(format!("VirusTotal returned HTTP {code} for the upload.")),
    }
    let payload = response.into_body().with_config().limit(64 * 1024).read_to_string()
        .map_err(|_| "VirusTotal did not return a readable upload receipt.".to_string())?;
    let payload: serde_json::Value = serde_json::from_str(&payload)
        .map_err(|_| "VirusTotal did not return a valid upload receipt.".to_string())?;
    if payload.pointer("/data/type").and_then(serde_json::Value::as_str) != Some("analysis")
        || payload.pointer("/data/id").and_then(serde_json::Value::as_str).is_none_or(str::is_empty)
    {
        return Err("VirusTotal did not return an analysis ID for the upload.".to_string());
    }
    Ok(VirusTotalSubmission { report_url: direct_virustotal_urls(&hash).0 })
}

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
        if clean.len() == 64 && clean.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            format!("https://www.virustotal.com/gui/file/{clean}")
        } else {
            FILE_UPLOAD_PAGE.to_string()
        },
        FILE_UPLOAD_PAGE.to_string(),
    )
}

fn encode_search_segment(raw: &str) -> String {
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
    let encoded = encode_search_segment(clean_url);
    (
        format!("https://www.virustotal.com/gui/search/{encoded}"),
        URL_SCAN_PAGE.to_string(),
    )
}

/// Performs an opt-in, hash-only VirusTotal v3 lookup for `sha256`. Never uploads files.
pub fn lookup_virustotal_hash(sha256: &str, api_key: Option<&str>) -> VirusTotalReview {
    let clean_hash = sha256.trim().to_ascii_lowercase();
    let (report_url, upload_url) = direct_virustotal_urls(&clean_hash);
    let instructions = "Open the direct VirusTotal link to review independent vendor results for this SHA-256. If VirusTotal shows no matches yet, you may manually drop the file on virustotal.com or enter a free VirusTotal API v3 key for one-click hash lookups (hash lookups do not upload file bytes).".to_string();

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

#[cfg(test)]
mod upload_tests {
    use std::{io::{BufRead, BufReader, Write}, net::TcpListener};

    use super::*;

    #[test]
    fn rejects_changed_bytes_and_empty_uploads() {
        let changed = VirusTotalUploadInput::Bytes {
            name: "sample.exe".to_string(), bytes: b"harmless".to_vec(), sha256: Some("a".repeat(64)),
        };
        let empty = VirusTotalUploadInput::Bytes {
            name: "sample.exe".to_string(), bytes: Vec::new(), sha256: None,
        };
        assert!(prepare_upload(changed).unwrap_err().contains("differs"));
        assert!(prepare_upload(empty).unwrap_err().contains("nonempty"));
    }

    #[test]
    fn uploads_harmless_multipart_and_checks_receipts_and_quota() {
        let input = VirusTotalUploadInput::Bytes {
            name: "demo\"\r\n.zip".to_string(), bytes: b"harmless sample".to_vec(), sha256: None,
        };
        let (name, hash, bytes) = prepare_upload(input).expect("prepare harmless fixture");
        assert_eq!(name, "demo___.zip");
        let (content_type, body) = multipart_file(&name, &hash, &bytes).expect("multipart body");
        let agent: Agent = Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(4)))
            .http_status_as_error(false)
            .build()
            .into();
        for (status, payload, expected) in [
            (200, r#"{"data":{"type":"analysis","id":"receipt"}}"#, "ok"),
            (200, "{}", "analysis ID"),
            (429, "{}", "quota"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
            let endpoint = format!("http://{}/api/v3/files", listener.local_addr().unwrap());
            let expected_body = body.clone();
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("upload connection");
                stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                let mut stream = BufReader::new(stream);
                let mut headers = String::new();
                loop {
                    let mut line = String::new();
                    assert_ne!(stream.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" { break; }
                    headers.push_str(&line.to_ascii_lowercase());
                }
                assert!(headers.starts_with("post /api/v3/files http/1.1"));
                assert!(headers.contains("x-apikey: test-key\r\n"));
                assert!(headers.contains("content-type: multipart/form-data; boundary="));
                let mut received = vec![0; expected_body.len()];
                stream.read_exact(&mut received).unwrap();
                assert_eq!(received, expected_body);
                assert!(received.windows(b"harmless sample".len()).any(|part| part == b"harmless sample"));
                write!(stream.get_mut(), "HTTP/1.1 {status} test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len()).unwrap();
            });
            let result = send_upload(&agent, &endpoint, "test-key", &content_type, &body, &hash);
            server.join().expect("validate multipart request");
            if expected == "ok" {
                assert_eq!(result.expect("accepted upload").report_url, direct_virustotal_urls(&hash).0);
            } else {
                assert!(result.unwrap_err().contains(expected));
            }
        }
    }
}
