package dev.dontkwo.vibeguard

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

data class InstalledAppAudit(
    val packageName: String,
    val label: String,
    val highRiskPermissions: List<String>,
    val signerSha256: String,
    val signerChanged: Boolean,
    val isSystemApp: Boolean = false,
    val apkPath: String? = null,
)

object PackageAuditor {
    private val highRiskPerms = setOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.REQUEST_INSTALL_PACKAGES",
    )

    fun classifyPermissions(requestedPermissions: List<String>): List<String> {
        return requestedPermissions.filter { perm -> highRiskPerms.contains(perm) }
    }

    fun hasSignerChanged(previousSha256: String?, currentSha256: String): Boolean {
        if (previousSha256.isNullOrBlank() || currentSha256.isBlank()) {
            return false
        }
        return !previousSha256.equals(currentSha256, ignoreCase = true)
    }

    fun loadBaselineSigners(context: Context): Map<String, String> {
        val prefs = context.getSharedPreferences("vibeguard_signers", Context.MODE_PRIVATE)
        val out = mutableMapOf<String, String>()
        for ((k, v) in prefs.all) {
            if (v is String && v.isNotBlank()) {
                out[k] = v
            }
        }
        return out
    }

    fun saveMissingSigners(context: Context, audits: List<InstalledAppAudit>) {
        val prefs = context.getSharedPreferences("vibeguard_signers", Context.MODE_PRIVATE)
        val editor = prefs.edit()
        for (audit in audits) {
            if (audit.signerSha256.isNotBlank() && !prefs.contains(audit.packageName)) {
                editor.putString(audit.packageName, audit.signerSha256)
            }
        }
        editor.apply()
    }

    fun auditInstalledPackages(
        context: Context,
        baselineSigners: Map<String, String>,
    ): List<InstalledAppAudit> {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
        val packages: List<PackageInfo> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(flags)
        }

        return packages.map { info ->
            val perms = info.requestedPermissions?.toList().orEmpty()
            val risky = classifyPermissions(perms)
            val signer = extractSignerSha256(info)
            val appInfo = info.applicationInfo
            val label = appInfo?.loadLabel(pm)?.toString() ?: info.packageName
            val flagsVal = appInfo?.flags ?: 0
            val isSys = (flagsVal and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
            InstalledAppAudit(
                packageName = info.packageName,
                label = label,
                highRiskPermissions = risky,
                signerSha256 = signer,
                signerChanged = hasSignerChanged(baselineSigners[info.packageName], signer),
                isSystemApp = isSys,
                apkPath = appInfo?.sourceDir,
            )
        }
    }

    private fun extractSignerSha256(info: PackageInfo): String {
        val signingInfo = info.signingInfo ?: return ""
        val certBytes = signingInfo.apkContentsSigners.firstOrNull()?.toByteArray() ?: return ""
        val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
        return digest.joinToString("") { b -> "%02x".format(b) }
    }
}
