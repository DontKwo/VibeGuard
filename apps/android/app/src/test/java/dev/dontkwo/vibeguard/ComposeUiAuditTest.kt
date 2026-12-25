package dev.dontkwo.vibeguard

import androidx.compose.runtime.mutableStateListOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class ComposeUiAuditTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun exercisesAllAndroidNavigationAndControls() {
        var pickCount = 0
        var applyCount = 0
        var stopCount = 0
        var scanAppCount = 0
        val openedUrls = mutableListOf<String>()
        val blocked = mutableStateListOf<String>()
        val sampleAudits = listOf(
            InstalledAppAudit(
                packageName = "com.example.sample",
                label = "Sample App",
                highRiskPermissions = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
                signerSha256 = "abcd1234abcd1234",
                signerChanged = false,
                isSystemApp = false,
                apkPath = "/data/app/sample.apk",
            ),
        )

        composeRule.setContent {
            VibeGuardAndroidScreen(
                summary = "Ready to inspect APK",
                audits = sampleAudits,
                blockedPackages = blocked,
                onPickApk = { pickCount += 1 },
                onScanInstalledApp = { scanAppCount += 1 },
                onToggleBlock = { pkg ->
                    if (blocked.contains(pkg)) blocked.remove(pkg) else blocked.add(pkg)
                },
                onApplyVpn = { applyCount += 1 },
                onStopVpn = { stopCount += 1 },
                onOpenUrl = { url -> openedUrls.add(url) },
            )
        }

        composeRule.onNodeWithTag("info.toggle").performClick()
        composeRule.onNodeWithTag("theme.toggle").performClick()
        composeRule.onNodeWithTag("scan.pick_apk").performClick()
        assertEquals(1, pickCount)
        composeRule.onNodeWithTag("scan.url_input").performTextInput("https://example.com")
        composeRule.onNodeWithTag("scan.open_vt_url").performClick()
        assertEquals(listOf("https://example.com"), openedUrls)

        composeRule.onNodeWithTag("nav.audit").performClick()
        composeRule.onNodeWithTag("audit.inspect").performClick()
        composeRule.onNodeWithText("com.example.sample", substring = true).assertIsDisplayed()
        composeRule.onNodeWithTag("audit.scan_one").performClick()
        assertEquals(1, scanAppCount)
        composeRule.onNodeWithTag("audit.tier_toggle").performClick()

        composeRule.onNodeWithTag("nav.network").performClick()
        composeRule.onNodeWithTag("vpn.toggle_app").performClick()
        assertTrue(blocked.contains("com.example.sample"))
        composeRule.onNodeWithTag("vpn.apply").performClick()
        composeRule.onNodeWithTag("vpn.stop").performClick()
        assertEquals(1, applyCount)
        assertEquals(1, stopCount)

        composeRule.onNodeWithTag("nav.check").performClick()
        composeRule.onNodeWithText("Ready to inspect APK").assertIsDisplayed()
    }
}
