//! JNI bindings exposing `vibeguard-core` to Android Kotlin callers.

use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::jstring;
use vibeguard_core::Scanner;
use vibeguard_core::types::{EngineProfile, ScanDepth, ScanLimits, ScanToolConfig};

/// Scans a file buffer natively via Rust `vibeguard-core` and returns JSON `ScanReport`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_dontkwo_vibeguard_RustScannerBridge_nativeScanBytes<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    name: JString<'local>,
    bytes: JByteArray<'local>,
) -> jstring {
    let file_name: String = env
        .get_string(&name)
        .map(|s| s.into())
        .unwrap_or_else(|_| "unknown.apk".to_string());
    let data: Vec<u8> = env.convert_byte_array(bytes).unwrap_or_default();

    let json = match Scanner::new(EngineProfile::AndroidNative, ScanLimits::default()) {
        Ok(scanner) => {
            let config = ScanToolConfig::from_depth(ScanDepth::Deep);
            let report = scanner.scan_bytes_with_config(&file_name, &data, None, &[], &config);
            serde_json::to_string(&report)
                .unwrap_or_else(|err| format!(r#"{{"error":"{err}"}}"#))
        }
        Err(err) => format!(r#"{{"error":"{err}"}}"#),
    };

    match env.new_string(json) {
        Ok(jstr) => jstr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
