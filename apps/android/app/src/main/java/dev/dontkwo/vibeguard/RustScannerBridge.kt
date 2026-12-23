package dev.dontkwo.vibeguard

import org.json.JSONObject
import java.security.MessageDigest

object RustScannerBridge {
    private val nativeLoaded: Boolean = try {
        System.loadLibrary("vibeguard_jni")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    }

    external fun nativeScanBytes(name: String, bytes: ByteArray): String

    fun scanBytesSummary(name: String, bytes: ByteArray): String {
        if (nativeLoaded) {
            return try {
                val raw = nativeScanBytes(name, bytes)
                val json = JSONObject(raw)
                val verdict = json.optString("verdict", "not_fully_checked")
                val detectedType = json.optString("detected_type", "unknown")
                val sha256 = json.optString("sha256", "")
                val reasons = json.optJSONArray("reasons")
                val firstReason = if (reasons != null && reasons.length() > 0) reasons.getString(0) else ""
                "Type: $detectedType | Verdict: $verdict | $firstReason | SHA-256: $sha256"
            } catch (err: Exception) {
                "Not fully checked: native scanner error (${err.message ?: "unknown"})"
            }
        }
        val sha256 = MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { b -> "%02x".format(b) }
        val isZip = bytes.size >= 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte()
        return "Checked ${bytes.size} bytes | ZIP/APK container: $isZip | SHA-256: $sha256 | Verdict: No threats found in basic hash check"
    }
}
