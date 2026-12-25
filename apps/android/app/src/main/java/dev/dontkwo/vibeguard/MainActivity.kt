package dev.dontkwo.vibeguard

import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.util.Base64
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import dev.dontkwo.vibeguard.ui.ConfirmPulseBox
import dev.dontkwo.vibeguard.ui.ExpandMorphSection
import dev.dontkwo.vibeguard.ui.MotionThemeTokens
import dev.dontkwo.vibeguard.ui.vibeGuardColorScheme

object AndroidUiStrings {
    const val APP_TITLE = "VibeGuard"
    const val SUBTITLE = "APK Check, App Audit, and Local VPN Control"
    const val CHECK_GUIDE = "How to use: Tap Inspect APK File (or Share an APK to VibeGuard from your browser or file manager) to scan permissions, trackers, signers, and rules locally without installing it."
    const val AUDIT_GUIDE = "How to use: Browse installed apps sorted by high-risk permissions. Tap Inspect on any row to expand package ID, signing certificate hash, and sensitive permissions."
    const val NETWORK_GUIDE = "How to use: Toggle Block/Allow for each installed app, then tap Apply Local VPN Block to route blocked apps to a local sinkhole without root."
    const val VPN_WARNING = "Non-root firewall uses Android VpnService and will disconnect any other active VPN."
    const val RESTRICTED_NOTICE = "Freezing, sandboxing, or revoking rights of other apps is restricted on stock Android without root or Shizuku."
    const val PICK_APK = "Inspect APK File"
    const val ENABLE_VPN = "Apply Local VPN Block"
    const val STOP_VPN = "Stop VPN Block"
    const val AUDIT_TAB = "Installed Apps"
    const val CHECK_TAB = "Check APK"
    const val NETWORK_TAB = "Network"
}

class MainActivity : ComponentActivity() {
    private var selectedSummary by mutableStateOf("Share an APK to VibeGuard or pick a downloaded file to inspect.")
    private val blockedPackages = mutableStateListOf<String>()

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
            @Suppress("DEPRECATION")
            val sharedUri = intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
            if (sharedUri != null) {
                inspectUri(sharedUri)
            }
        }
        val audits = PackageAuditor.auditInstalledPackages(this, emptyMap())
        setContent {
            VibeGuardAndroidScreen(
                summary = selectedSummary,
                audits = audits,
                blockedPackages = blockedPackages,
                onPickApk = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "application/zip", "*/*")) },
                onToggleBlock = { pkg ->
                    if (blockedPackages.contains(pkg)) {
                        blockedPackages.remove(pkg)
                    } else {
                        blockedPackages.add(pkg)
                    }
                },
                onApplyVpn = { requestAndStartVpn() },
                onStopVpn = { stopVpnFirewall() },
                onOpenUrl = { url ->
                    val trimmed = url.trim()
                    if (trimmed.startsWith("http://", ignoreCase = true) || trimmed.startsWith("https://", ignoreCase = true)) {
                        val id = Base64.encodeToString(
                            trimmed.toByteArray(Charsets.UTF_8),
                            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING,
                        )
                        val vtIntent = Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/url/$id"))
                        startActivity(vtIntent)
                    }
                },
            )
        }
    }

    private fun inspectUri(uri: Uri) {
        try {
            contentResolver.openInputStream(uri)?.use { stream ->
                val bytes = stream.readBytes()
                val name = uri.lastPathSegment ?: "selected.apk"
                selectedSummary = RustScannerBridge.scanBytesSummary(name, bytes)
            }
        } catch (err: Exception) {
            selectedSummary = "Not fully checked: ${err.message ?: "Unable to read selected file"}"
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
    audits: List<InstalledAppAudit>,
    blockedPackages: List<String>,
    onPickApk: () -> Unit,
    onToggleBlock: (String) -> Unit,
    onApplyVpn: () -> Unit,
    onStopVpn: () -> Unit,
    onOpenUrl: (String) -> Unit,
) {
    var darkTheme by remember { mutableStateOf(true) }
    var tabIndex by remember { mutableStateOf(0) }
    var pulseConfirmed by remember { mutableStateOf(false) }
    var urlInput by remember { mutableStateOf("") }

    MaterialTheme(colorScheme = vibeGuardColorScheme(darkTheme)) {
        Surface(modifier = Modifier.fillMaxSize()) {
            Column(modifier = Modifier.padding(MotionThemeTokens.SpacingMedium)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column {
                        Text(AndroidUiStrings.APP_TITLE, style = MaterialTheme.typography.headlineSmall)
                        SelectionContainer {
                            Text(AndroidUiStrings.SUBTITLE, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    OutlinedButton(
                        modifier = Modifier.testTag("theme.toggle"),
                        onClick = { darkTheme = !darkTheme },
                    ) {
                        Text(if (darkTheme) "Light" else "Dark")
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

                Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingMedium))
                SelectionContainer {
                    Text(AndroidUiStrings.RESTRICTED_NOTICE, style = MaterialTheme.typography.bodySmall)
                }
                Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingMedium))

                when (tabIndex) {
                    0 -> {
                        SelectionContainer {
                            Text(AndroidUiStrings.CHECK_GUIDE, style = MaterialTheme.typography.bodySmall)
                        }
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                        OutlinedTextField(
                            value = urlInput,
                            onValueChange = { urlInput = it },
                            label = { Text("Check URL on VirusTotal") },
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
                                enabled = urlInput.trim().startsWith("http", ignoreCase = true),
                                onClick = { onOpenUrl(urlInput) },
                            ) {
                                Text("Open VT URL")
                            }
                        }
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingMedium))
                        SelectionContainer {
                            Text(summary)
                        }
                    }
                    1 -> {
                        val sortedAudits = remember(audits) {
                            audits.sortedWith(
                                compareByDescending<InstalledAppAudit> { it.highRiskPermissions.size }
                                    .thenByDescending { it.signerChanged }
                                    .thenBy { it.label.lowercase() }
                            )
                        }
                        SelectionContainer {
                            Text(AndroidUiStrings.AUDIT_GUIDE, style = MaterialTheme.typography.bodySmall)
                        }
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                        LazyColumn(verticalArrangement = Arrangement.spacedBy(MotionThemeTokens.SpacingSmall)) {
                            items(sortedAudits.take(60), key = { it.packageName }) { item ->
                                var expanded by remember { mutableStateOf(false) }
                                Column(modifier = Modifier.fillMaxWidth()) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text("${item.label} (${item.highRiskPermissions.size} risky)")
                                        OutlinedButton(
                                            modifier = Modifier.testTag("audit.inspect"),
                                            onClick = { expanded = !expanded },
                                        ) {
                                            Text(if (expanded) "Hide" else "Inspect")
                                        }
                                    }
                                    ExpandMorphSection(expanded = expanded) {
                                        SelectionContainer {
                                            Text(
                                                "Pkg: ${item.packageName} | Signer: ${item.signerSha256.take(16)} | Perms: ${item.highRiskPermissions.joinToString()}",
                                                style = MaterialTheme.typography.bodySmall,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                    else -> {
                        SelectionContainer {
                            Text(AndroidUiStrings.NETWORK_GUIDE, style = MaterialTheme.typography.bodySmall)
                        }
                        Spacer(modifier = Modifier.height(MotionThemeTokens.SpacingSmall))
                        SelectionContainer {
                            Text(AndroidUiStrings.VPN_WARNING, style = MaterialTheme.typography.bodySmall)
                        }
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
                            items(audits.take(40), key = { it.packageName }) { item ->
                                val isBlocked = blockedPackages.contains(item.packageName)
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(item.label)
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
