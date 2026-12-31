package dev.dontkwo.vibeguard

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import dev.dontkwo.vibeguard.ui.ConfirmPulseBox
import dev.dontkwo.vibeguard.ui.ExpandMorphSection
import dev.dontkwo.vibeguard.ui.MotionThemeTokens
import dev.dontkwo.vibeguard.ui.vibeGuardColorScheme
import java.io.File

object AndroidUiStrings {
    const val APP_TITLE = "VibeGuard"
    const val SUBTITLE = "APK Check, App Audit, and Local VPN Control"
    const val CHECK_GUIDE = "Pick an APK file, share one from another app, or enter a website URL. Deep Scan inspects permissions, trackers, signers, and malware rules locally without installing."
    const val AUDIT_GUIDE = "My Apps filters out built-in Android system packages. Tap Scan APK on any installed app to run Deep Scan directly on its APK package."
    const val NETWORK_GUIDE = "Toggle Block or Allow for installed apps, then tap Apply Local VPN Block to route blocked apps to a local sinkhole without root."
    const val VPN_WARNING = "Non-root firewall uses Android VpnService and disconnects other VPNs while active."
    const val RESTRICTED_NOTICE = "Freezing or revoking other apps' rights is restricted on stock Android without root or Shizuku."
    const val PICK_APK = "Inspect APK File"
    const val ENABLE_VPN = "Apply Local VPN Block"
    const val STOP_VPN = "Stop VPN Block"
    const val AUDIT_TAB = "Installed Apps"
    const val CHECK_TAB = "Check APK"
    const val NETWORK_TAB = "Network"
}

class MainActivity : ComponentActivity() {
    private var selectedSummary by mutableStateOf("Pick an APK file or enter a link to run a Deep Scan.")
    private var selectedSha256 by mutableStateOf("")
    private val blockedPackages = mutableStateListOf<String>()
    private val appScanSummaries = mutableStateMapOf<String, String>()

    private val apkPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            inspectUri(uri)
        }
    }

    private val vpnPermissionLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnFirewall()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (intent?.action == Intent.ACTION_SEND) {
            selectedSummary = "Shared item detected. Choose an APK or archive via Deep Scan to inspect safely."
            selectedSha256 = ""
        }
        val baselineSigners = PackageAuditor.loadBaselineSigners(this)
        val audits = PackageAuditor.auditInstalledPackages(this, baselineSigners)
        PackageAuditor.saveMissingSigners(this, audits)

        setContent {
            VibeGuardAndroidScreen(
                summary = selectedSummary,
                selectedSha256 = selectedSha256,
                audits = audits,
                appScanSummaries = appScanSummaries,
                blockedPackages = blockedPackages,
                onPickApk = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "application/zip", "*/*")) },
                onScanInstalledApp = { app -> scanInstalledApk(app) },
                onScanAllUserApps = { list ->
                    for (app in list) {
                        scanInstalledApk(app)
                    }
                },
                onToggleBlock = { pkg ->
                    if (blockedPackages.contains(pkg)) {
                        blockedPackages.remove(pkg)
                    } else {
                        blockedPackages.add(pkg)
                    }
                },
                onApplyVpn = { requestAndStartVpn() },
                onStopVpn = { stopVpnFirewall() },
                onOpenUrl = { rawTarget -> openInVirusTotal(rawTarget) },
            )
        }
    }

    private fun openInVirusTotal(rawTarget: String) {
        val trimmed = rawTarget.trim()
        val dest = if (trimmed.startsWith("http://", ignoreCase = true) || trimmed.startsWith("https://", ignoreCase = true)) {
            "https://www.virustotal.com/gui/search?query=${Uri.encode(trimmed)}"
        } else if (trimmed.length == 64) {
            "https://www.virustotal.com/gui/file/${trimmed.lowercase()}"
        } else {
            return
        }
        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(dest)))
    }

    private fun inspectUri(uri: Uri) {
        val scheme = uri.scheme?.lowercase()
        if (scheme != ContentResolver.SCHEME_CONTENT && scheme != ContentResolver.SCHEME_FILE) {
            selectedSummary = "Unsupported file URI scheme."
            selectedSha256 = ""
            return
        }
        val authority = uri.authority?.lowercase()
        if (authority != null && authority.startsWith(packageName.lowercase())) {
            selectedSummary = "Cannot inspect internal application files."
            selectedSha256 = ""
            return
        }
        try {
            contentResolver.openInputStream(uri)?.use { stream ->
                val bytes = stream.readBytes()
                val name = uri.lastPathSegment ?: "selected.apk"
                val report = RustScannerBridge.scanBytesDetailed(name, bytes)
                selectedSummary = report.summary
                selectedSha256 = report.sha256
            }
        } catch (err: Exception) {
            selectedSummary = "Not fully checked: ${err.message ?: "Unable to read selected file"}"
            selectedSha256 = ""
        }
    }

    private fun scanInstalledApk(app: InstalledAppAudit) {
        val path = app.apkPath
        if (path.isNullOrBlank()) {
            appScanSummaries[app.packageName] = "APK path unavailable on this device."
            return
        }
        try {
            val bytes = File(path).readBytes()
            val report = RustScannerBridge.scanBytesDetailed("${app.packageName}.apk", bytes)
            appScanSummaries[app.packageName] = report.summary
        } catch (err: Exception) {
            appScanSummaries[app.packageName] = "Not fully checked: ${err.message ?: "Read blocked"}"
        }
    }

    private fun requestAndStartVpn() {
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnPermissionLauncher.launch(prep)
        } else {
            startVpnFirewall()
        }
    }

    private fun startVpnFirewall() {
        val intent = Intent(this, VibeGuardVpnService::class.java).apply {
            putStringArrayListExtra(VibeGuardVpnService.EXTRA_BLOCKED_PACKAGES, ArrayList(blockedPackages))
        }
        startService(intent)
    }

    private fun stopVpnFirewall() {
        val intent = Intent(this, VibeGuardVpnService::class.java).apply {
            action = VibeGuardVpnService.ACTION_STOP
        }
        startService(intent)
    }
}

@Composable
fun VibeGuardAndroidScreen(
    summary: String,
    selectedSha256: String = "",
    audits: List<InstalledAppAudit>,
    appScanSummaries: Map<String, String> = emptyMap(),
    blockedPackages: List<String>,
    onPickApk: () -> Unit,
    onScanInstalledApp: (InstalledAppAudit) -> Unit = {},
    onScanAllUserApps: (List<InstalledAppAudit>) -> Unit = {},
    onToggleBlock: (String) -> Unit,
    onApplyVpn: () -> Unit,
    onStopVpn: () -> Unit,
    onOpenUrl: (String) -> Unit,
) {
    var darkTheme by remember { mutableStateOf(true) }
    var tabIndex by remember { mutableStateOf(0) }
    var pulseConfirmed by remember { mutableStateOf(false) }
    var helpOpen by remember { mutableStateOf(false) }
    var showSystemApps by remember { mutableStateOf(false) }
    var urlInput by remember { mutableStateOf("") }
    var appSearch by remember { mutableStateOf("") }

    val filteredAudits = remember(audits, showSystemApps, appSearch) {
        val q = appSearch.trim().lowercase()
        audits
            .filter { item -> showSystemApps || !item.isSystemApp }
            .filter { item ->
                q.isEmpty() ||
                    item.label.lowercase().contains(q) ||
                    item.packageName.lowercase().contains(q)
            }
            .sortedWith(
                compareByDescending<InstalledAppAudit> { it.signerChanged }
                    .thenByDescending { it.highRiskPermissions.size }
                    .thenBy { it.label.lowercase() },
            )
    }

    MaterialTheme(colorScheme = vibeGuardColorScheme(darkTheme)) {
        Surface(modifier = Modifier.fillMaxSize()) {
            Column(modifier = Modifier.padding(MotionThemeTokens.SpacingMedium)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(AndroidUiStrings.APP_TITLE, style = MaterialTheme.typography.headlineSmall)
                        SelectionContainer {
                            Text(AndroidUiStrings.SUBTITLE, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(MotionThemeTokens.SpacingSmall)) {
                        OutlinedButton(
                            modifier = Modifier.testTag("info.toggle"),
                            onClick = { helpOpen = !helpOpen },
                        ) {
                            Text(if (helpOpen) "Hide Help" else "Help")
                        }
                        OutlinedButton(
                            modifier = Modifier.testTag("theme.toggle"),
                            onClick = { darkTheme = !darkTheme },
                        ) {
                            Text(if (darkTheme) "Light" else "Dark")
                        }
                    }
                }

                Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                Row(horizontalArrangement = Arrangement.spacedBy(MotionThemeTokens.SpacingSmall)) {
                    Button(modifier = Modifier.testTag("nav.check"), onClick = { tabIndex = 0 }) {
                        Text(AndroidUiStrings.CHECK_TAB)
                    }
                    Button(modifier = Modifier.testTag("nav.audit"), onClick = { tabIndex = 1 }) {
                        Text(AndroidUiStrings.AUDIT_TAB)
                    }
                    Button(modifier = Modifier.testTag("nav.network"), onClick = { tabIndex = 2 }) {
                        Text(AndroidUiStrings.NETWORK_TAB)
                    }
                }

                ExpandMorphSection(expanded = helpOpen) {
                    val activeGuide = when (tabIndex) {
                        0 -> AndroidUiStrings.CHECK_GUIDE
                        1 -> AndroidUiStrings.AUDIT_GUIDE
                        else -> "${AndroidUiStrings.NETWORK_GUIDE} ${AndroidUiStrings.VPN_WARNING} ${AndroidUiStrings.RESTRICTED_NOTICE}"
                    }
                    Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                    SelectionContainer {
                        Text(activeGuide, style = MaterialTheme.typography.bodySmall)
                    }
                }

                Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingMedium))

                when (tabIndex) {
                    0 -> {
                        OutlinedTextField(
                            value = urlInput,
                            onValueChange = { urlInput = it },
                            label = { Text("Check website link on VirusTotal") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().testTag("scan.url_input"),
                        )
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                        Row(horizontalArrangement = Arrangement.spacedBy(MotionThemeTokens.SpacingSmall)) {
                            ConfirmPulseBox(confirmed = pulseConfirmed, onResetPulse = { pulseConfirmed = false }) {
                                Button(
                                    modifier = Modifier.testTag("scan.pick_apk"),
                                    onClick = {
                                        pulseConfirmed = true
                                        onPickApk()
                                    },
                                ) {
                                    Text(AndroidUiStrings.PICK_APK)
                                }
                            }
                            OutlinedButton(
                                modifier = Modifier.testTag("scan.open_vt_url"),
                                enabled = urlInput.trim().startsWith("http", ignoreCase = true) || selectedSha256.length == 64,
                                onClick = {
                                    val linkTarget = if (urlInput.trim().startsWith("http", ignoreCase = true)) {
                                        urlInput
                                    } else {
                                        selectedSha256
                                    }
                                    onOpenUrl(linkTarget)
                                },
                            ) {
                                Text("Open VirusTotal")
                            }
                        }
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingMedium))
                        SelectionContainer {
                            Text(summary)
                        }
                    }
                    1 -> {
                        OutlinedTextField(
                            value = appSearch,
                            onValueChange = { appSearch = it },
                            label = { Text("Search installed apps") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().testTag("audit.search"),
                        )
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                        Row(horizontalArrangement = Arrangement.spacedBy(MotionThemeTokens.SpacingSmall)) {
                            OutlinedButton(
                                modifier = Modifier.testTag("audit.tier_toggle"),
                                onClick = { showSystemApps = !showSystemApps },
                            ) {
                                Text(if (showSystemApps) "All Apps (${filteredAudits.size})" else "My Apps (${filteredAudits.size})")
                            }
                            Button(
                                modifier = Modifier.testTag("audit.scan_all"),
                                onClick = { onScanAllUserApps(filteredAudits.take(60)) },
                            ) {
                                Text("Scan Listed Apps")
                            }
                        }
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                        LazyColumn(verticalArrangement = Arrangement.spacedBy(MotionThemeTokens.SpacingSmall)) {
                            items(filteredAudits, key = { it.packageName }) { item ->
                                var expanded by remember { mutableStateOf(false) }
                                val scanDetail = appScanSummaries[item.packageName]
                                Column(modifier = Modifier.fillMaxWidth()) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text(
                                            "${item.label} (${item.highRiskPermissions.size} risky)",
                                            modifier = Modifier.weight(1f),
                                        )
                                        Row(horizontalArrangement = Arrangement.spacedBy(MotionThemeTokens.SpacingSmall)) {
                                            OutlinedButton(
                                                modifier = Modifier.testTag("audit.scan_one"),
                                                onClick = {
                                                    onScanInstalledApp(item)
                                                    expanded = true
                                                },
                                            ) {
                                                Text("Scan APK")
                                            }
                                            OutlinedButton(
                                                modifier = Modifier.testTag("audit.inspect"),
                                                onClick = { expanded = !expanded },
                                            ) {
                                                Text(if (expanded) "Hide" else "Inspect")
                                            }
                                        }
                                    }
                                    ExpandMorphSection(expanded = expanded) {
                                        SelectionContainer {
                                            Text(
                                                "Pkg: ${item.packageName} | Signer: ${item.signerSha256.take(16)} | Changed: ${item.signerChanged} | Perms: ${item.highRiskPermissions.joinToString()}${if (scanDetail != null) "\nScan: $scanDetail" else ""}",
                                                style = MaterialTheme.typography.bodySmall,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                    else -> {
                        OutlinedTextField(
                            value = appSearch,
                            onValueChange = { appSearch = it },
                            label = { Text("Search apps to block or allow") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().testTag("vpn.search"),
                        )
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                        Row(horizontalArrangement = Arrangement.spacedBy(MotionThemeTokens.SpacingSmall)) {
                            Button(modifier = Modifier.testTag("vpn.apply"), onClick = onApplyVpn) {
                                Text(AndroidUiStrings.ENABLE_VPN)
                            }
                            OutlinedButton(modifier = Modifier.testTag("vpn.stop"), onClick = onStopVpn) {
                                Text(AndroidUiStrings.STOP_VPN)
                            }
                        }
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                        LazyColumn(verticalArrangement = Arrangement.spacedBy(MotionThemeTokens.SpacingSmall)) {
                            items(filteredAudits, key = { it.packageName }) { item ->
                                val isBlocked = blockedPackages.contains(item.packageName)
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(item.label, modifier = Modifier.weight(1f))
                                    OutlinedButton(
                                        modifier = Modifier.testTag("vpn.toggle_app"),
                                        onClick = { onToggleBlock(item.packageName) },
                                    ) {
                                        Text(if (isBlocked) "Blocked" else "Allow")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
