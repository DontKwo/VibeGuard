package dev.dontkwo.vibeguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PackageAuditTest {
    @Test
    fun detectsHighRiskAndroidPermissions() {
        val perms = listOf(
            "android.permission.INTERNET",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.SYSTEM_ALERT_WINDOW",
        )
        val risky = PackageAuditor.classifyPermissions(perms)
        assertEquals(2, risky.size)
        assertTrue(risky.contains("android.permission.BIND_ACCESSIBILITY_SERVICE"))
    }

    @Test
    fun flagsSignerCertificateChange() {
        assertTrue(PackageAuditor.hasSignerChanged("aaaa1111", "bbbb2222"))
        assertFalse(PackageAuditor.hasSignerChanged("aaaa1111", "AAAA1111"))
        assertFalse(PackageAuditor.hasSignerChanged(null, "bbbb2222"))
    }
}
