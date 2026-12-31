#![forbid(unsafe_code)]

//! WebAssembly bridge exposing VibeGuard static scanning to browser Web Workers.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vibeguard_core::types::{EngineProfile, ScanLimits, ScanToolConfig, VirtualEntry};
use vibeguard_core::Scanner;
use wasm_bindgen::prelude::*;

#[derive(Deserialize)]
struct JsVirtualEntry {
    path: String,
    data: Vec<u8>,
}

#[derive(Serialize)]
struct EngineCapabilities {
    engine: &'static str,
    profile: &'static str,
    offline_only: bool,
    lighter_than_desktop: bool,
    can_control_network: bool,
    can_control_processes: bool,
    can_control_admin: bool,
    can_sandbox_apps: bool,
    note: &'static str,
}

/// Initializes panic hook once per Web Worker load.
#[wasm_bindgen]
pub fn init_worker() {
    console_error_panic_hook::set_once();
}

/// Returns honest browser sandbox limitations and engine profile metadata.
#[wasm_bindgen]
pub fn engine_capabilities() -> Result<JsValue, JsValue> {
    let caps = EngineCapabilities {
        engine: "YARA-X + pure-Rust binary/archive/repo analyzers",
        profile: "browser_lite_wasm",
        offline_only: true,
        lighter_than_desktop: true,
        can_control_network: false,
        can_control_processes: false,
        can_control_admin: false,
        can_sandbox_apps: false,
        note: "Browser scan runs locally in your Web Worker with a lighter ruleset. Network, process, admin, and sandbox controls require the native Desktop or Android app.",
    };
    serde_wasm_bindgen::to_value(&caps).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Scans a single uploaded file byte buffer locally in WebAssembly.
#[wasm_bindgen]
pub fn scan_bytes(name: &str, data: &[u8]) -> Result<JsValue, JsValue> {
    let scanner = Scanner::new(EngineProfile::BrowserLiteWasm, ScanLimits::browser_default())
        .map_err(|err| JsValue::from_str(&err))?;
    let report = scanner.scan_bytes(name, data, None, &[]);
    serde_wasm_bindgen::to_value(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Scans an uploaded file buffer locally in WebAssembly using user-configured scan depth and toggles.
#[wasm_bindgen]
pub fn scan_bytes_configured(name: &str, data: &[u8], config_json: JsValue) -> Result<JsValue, JsValue> {
    let config: ScanToolConfig = serde_wasm_bindgen::from_value(config_json).unwrap_or_default();
    let scanner = Scanner::new(EngineProfile::BrowserLiteWasm, ScanLimits::browser_default())
        .map_err(|err| JsValue::from_str(&err))?;
    let report = scanner.scan_bytes_with_config(name, data, None, &[], &config);
    serde_wasm_bindgen::to_value(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Inspects an HTTP/HTTPS URL statically for deception and risky download targets.
#[wasm_bindgen]
pub fn scan_url(raw_url: &str) -> Result<JsValue, JsValue> {
    let scanner = Scanner::new(EngineProfile::BrowserLiteWasm, ScanLimits::browser_default())
        .map_err(|err| JsValue::from_str(&err))?;
    let report = scanner
        .scan_url(raw_url)
        .map_err(|err| JsValue::from_str(&err))?;
    serde_wasm_bindgen::to_value(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Computes full SHA-256 hex incrementally across arbitrarily large browser File chunks.
#[wasm_bindgen]
pub struct WasmSha256Stream {
    hasher: Sha256,
}

#[wasm_bindgen]
impl WasmSha256Stream {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
    }

    pub fn finalize_hex(self) -> String {
        let digest = self.hasher.finalize();
        let mut out = String::with_capacity(digest.len() * 2);
        for byte in digest {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
}

impl Default for WasmSha256Stream {
    fn default() -> Self {
        Self::new()
    }
}

/// Recursively scans a folder or fetched GitHub repo tree locally in WebAssembly.
#[wasm_bindgen]
pub fn scan_virtual_tree(root_name: &str, entries_json: JsValue) -> Result<JsValue, JsValue> {
    let entries: Vec<JsVirtualEntry> = serde_wasm_bindgen::from_value(entries_json)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    let converted: Vec<VirtualEntry> = entries
        .into_iter()
        .map(|item| VirtualEntry {
            path: item.path,
            data: item.data,
        })
        .collect();
    let scanner = Scanner::new(EngineProfile::BrowserLiteWasm, ScanLimits::browser_default())
        .map_err(|err| JsValue::from_str(&err))?;
    let report = scanner.scan_virtual_tree(root_name, &converted, None);
    serde_wasm_bindgen::to_value(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Recursively scans a folder or repo tree locally in WebAssembly with user tool settings.
#[wasm_bindgen]
pub fn scan_virtual_tree_configured(
    root_name: &str,
    entries_json: JsValue,
    config_json: JsValue,
) -> Result<JsValue, JsValue> {
    let entries: Vec<JsVirtualEntry> = serde_wasm_bindgen::from_value(entries_json)
        .map_err(|err| JsValue::from_str(&err.to_string()))?;
    let config: ScanToolConfig = serde_wasm_bindgen::from_value(config_json).unwrap_or_default();
    let converted: Vec<VirtualEntry> = entries
        .into_iter()
        .map(|item| VirtualEntry {
            path: item.path,
            data: item.data,
        })
        .collect();
    let scanner = Scanner::new(EngineProfile::BrowserLiteWasm, ScanLimits::browser_default())
        .map_err(|err| JsValue::from_str(&err))?;
    let report = scanner.scan_virtual_tree_with_config(root_name, &converted, None, &config);
    serde_wasm_bindgen::to_value(&report).map_err(|err| JsValue::from_str(&err.to_string()))
}
