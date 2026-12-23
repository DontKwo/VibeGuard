package dev.dontkwo.vibeguard

import android.content.Context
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
            val label = info.applicationInfo?.loadLabel(pm)?.toString() ?: info.packageName
            InstalledAppAudit(
                packageName = info.packageName,
                label = label,
                highRiskPermissions = risky,
                signerSha256 = signer,
                signerChanged = hasSignerChanged(baselineSigners[info.packageName], signer),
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
