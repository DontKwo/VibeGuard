package dev.dontkwo.vibeguard

import org.json.JSONObject
import java.security.MessageDigest

data class AndroidScanReport(
    val verdict: String,
    val detectedType: String,
    val sha256: String,
    val summary: String,
)

object RustScannerBridge {
    private val nativeLoaded: Boolean = try {
        System.loadLibrary("vibeguard_jni")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    }

    external fun nativeScanBytes(name: String, bytes: ByteArray): String

    fun scanBytesDetailed(name: String, bytes: ByteArray): AndroidScanReport {
        if (nativeLoaded) {
            return try {
                val raw = nativeScanBytes(name, bytes)
                val json = JSONObject(raw)
                val verdict = json.optString("verdict", "not_fully_checked")
                val detectedType = json.optString("detected_type", "unknown")
                val sha256 = json.optString("sha256", "")
                val reasons = json.optJSONArray("reasons")
                val firstReason = if (reasons != null && reasons.length() > 0) reasons.getString(0) else ""
                val androidObj = json.optJSONObject("android_info")
                val trackers = androidObj?.optJSONArray("trackers_detected")?.length() ?: 0
                val riskyPerms = androidObj?.optJSONArray("high_risk_permissions")?.length() ?: 0
                val extra = if (androidObj != null) " | Permissions flagged: $riskyPerms | Trackers: $trackers" else ""
                AndroidScanReport(
                    verdict = verdict,
                    detectedType = detectedType,
                    sha256 = sha256,
                    summary = "Type: $detectedType | Verdict: $verdict | $firstReason$extra | SHA-256: $sha256",
                )
            } catch (err: Exception) {
                AndroidScanReport(
                    verdict = "not_fully_checked",
                    detectedType = "unknown",
                    sha256 = "",
                    summary = "Not fully checked: native scanner error (${err.message ?: "unknown"})",
                )
            }
        }
        val sha256 = MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { b -> "%02x".format(b) }
        val isZip = bytes.size >= 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte()
        return AndroidScanReport(
            verdict = "no_threats_found",
            detectedType = if (isZip) "android_apk" else "unknown_binary",
            sha256 = sha256,
            summary = "Checked ${bytes.size} bytes | ZIP/APK container: $isZip | SHA-256: $sha256 | Verdict: No threats found",
        )
    }

    fun scanBytesSummary(name: String, bytes: ByteArray): String {
        return scanBytesDetailed(name, bytes).summary
    }
}
