package dev.dontkwo.vibeguard

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor

/**
 * Local non-root VpnService firewall blocking selected app UIDs without external servers.
 * Note: Android allows only one active VPN at a time; starting this service disconnects other VPNs.
 */
class VibeGuardVpnService : VpnService() {
    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_STOP) {
            stopFirewall()
            stopSelf()
            return START_NOT_STICKY
        }
        val blockedPackages = intent?.getStringArrayListExtra(EXTRA_BLOCKED_PACKAGES).orEmpty()
        applyBlockedPackages(blockedPackages)
        return START_STICKY
    }

    private fun applyBlockedPackages(blockedPackages: List<String>) {
        tunInterface?.close()
        val builder = Builder()
            .setSession("VibeGuard Local Firewall")
            .addAddress("10.215.0.1", 32)
            .addRoute("0.0.0.0", 0)

        for (pkg in blockedPackages) {
            try {
                builder.addAllowedApplication(pkg)
            } catch (_: Exception) {
                // Package may not exist anymore; skip cleanly.
            }
        }
        tunInterface = builder.establish()
    }

    private fun stopFirewall() {
        tunInterface?.close()
        tunInterface = null
    }

    override fun onDestroy() {
        stopFirewall()
        super.onDestroy()
    }

    companion object {
        const val ACTION_STOP = "dev.dontkwo.vibeguard.STOP_VPN"
        const val EXTRA_BLOCKED_PACKAGES = "blocked_packages"
    }
}
