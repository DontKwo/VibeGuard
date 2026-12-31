import type { AppDiscoveryTier, ScanDepth, ScanToolConfig } from "./types";

export function defaultScanToolConfig(depth: ScanDepth = "deep"): ScanToolConfig {
  switch (depth) {
    case "quick":
      return {
        depth,
        use_yara: true,
        use_binary_audit: true,
        use_archive_unpack: false,
        use_secret_audit: false,
        use_authenticode: false,
        use_defender_cli: false,
        use_clamav_cli: false,
        use_circl_hashlookup: false,
        use_osv_dev: false,
        use_virustotal: false,
      };
    case "medium":
      return {
        depth,
        use_yara: true,
        use_binary_audit: true,
        use_archive_unpack: true,
        use_secret_audit: true,
        use_authenticode: true,
        use_defender_cli: true,
        use_clamav_cli: true,
        use_circl_hashlookup: false,
        use_osv_dev: false,
        use_virustotal: true,
      };
    case "deep":
    case "custom":
      return {
        depth,
        use_yara: true,
        use_binary_audit: true,
        use_archive_unpack: true,
        use_secret_audit: true,
        use_authenticode: true,
        use_defender_cli: true,
        use_clamav_cli: true,
        use_circl_hashlookup: true,
        use_osv_dev: true,
        use_virustotal: true,
      };
  }
}

export const SCAN_MODE_META: Record<ScanDepth, { label: string; help: string }> = {
  quick: {
    label: "Quick Scan",
    help: "Under 1 second. Checks malware patterns and app structure without unpacking big archives or going online.",
  },
  medium: {
    label: "Balanced Scan",
    help: "Opens archives safely, checks publisher certificates, runs Windows Defender / ClamAV, and checks VirusTotal.",
  },
  deep: {
    label: "Deep Scan",
    help: "Default. Runs every built-in and external checker, including known-good software lookup, dependency CVE lookup, and automatic VirusTotal lookup.",
  },
  custom: {
    label: "Custom Tools",
    help: "Pick exactly which built-in checks and outside antivirus or cloud lookup tools to run.",
  },
};

export const APP_DISCOVERY_TIER_META: Record<AppDiscoveryTier, { label: string; help: string }> = {
  user_apps: {
    label: "My Installed Apps",
    help: "Shows user-installed apps similar to Windows Programs & Features without system helpers.",
  },
  desktop_apps: {
    label: "All Program Folders",
    help: "Adds extra vendor programs found inside installed application folders.",
  },
  system_all: {
    label: "Everything (With System)",
    help: "Shows every executable found including helpers, updaters, and Windows tools.",
  },
};

export const SANDBOX_STRENGTH_LABELS: Record<string, { title: string; detail: string }> = {
  app_container_restricted: {
    title: "Windows Protective Sandbox",
    detail:
      "Blocks Admin rights, limits memory, optionally adds auto-close timers, isolates clipboard copy/paste, and blocks internet via Windows Firewall.",
  },
  strong_kernel_isolation: {
    title: "Linux Kernel Sandbox",
    detail:
      "Runs inside isolated user, process, and network namespaces so the program cannot touch your personal system.",
  },
  seatbelt_deprecated: {
    title: "macOS Seatbelt Sandbox",
    detail: "Restricts file writes, process spawning, and network rules using macOS sandbox profiles.",
  },
};

export const UI_STRINGS = {
  appName: "VibeGuard",
  subtitleBrowser: "Browser Safety Checker",
  subtitleDesktop: "Safety Checker & App Controls",
  themeDarkLabel: "Dark",
  themeLightLabel: "Light",
  themeToggleAria: "Switch color theme",
  downloadBtnLabel: "Get App",
  browserNoticeTitle: "Browser Safety Notice",
  browserNoticeBody:
    "Everything runs privately inside your browser with zero uploads. Web browsers cannot inspect installed apps, block internet, edit admin rights, or run sandboxes, so download the Desktop or Android app for those tools.",
  downloadsHeading: "Download VibeGuard Installers",
  dropzoneTitle: "Drop a file, installer, link, or folder here to check it",
  dropzoneHint:
    "Inspects downloads, apps, links, shortcuts, and folders safely without opening or running them.",
  browseFileLabel: "Pick a file",
  browseFolderLabel: "Pick a folder",
  omnibarLabel: "Paste a website link or file path",
  omnibarPlaceholder: "Paste a website (https://...), GitHub link, or file path...",
  scanActionBtn: "Check Now",
  scanningLabel: "Checking safely without running it...",
  exportJsonLabel: "Save JSON Report",
  exportMdLabel: "Save Text Summary",
  moreOptionsLabel: "What This App Can Do",
  closeLabel: "Close",
  checkModes: {
    single: "Check File or Link",
    programs: "Check Installed Apps",
  },
  tabs: {
    check: "Check Files",
    controls: "Internet & Admin",
    sandbox: "Safe Sandbox",
  },
  verdicts: {
    known_malicious: "Known malicious",
    suspicious: "Suspicious",
    no_threats_found: "No threats found",
    not_fully_checked: "Not fully checked",
  },
  pageGuides: {
    checkSingle:
      "Drop any file, archive, shortcut, or folder above, or paste a website link or direct .exe download link. Deep Scan inspects the actual file automatically.",
    checkPrograms:
      "Filter by My Installed Apps or Everything, check one or many programs, and scan them together without launching anything.",
    controls:
      "Manage Internet Access and Admin Rights in one place. Filter apps by blocked status, group similar apps together, or change Internet and Admin together on one timer.",
    sandbox:
      "Run questionable programs inside a locked bubble so they cannot gain Admin rights, read your clipboard, or reach the internet. Filter by wrapped status, group apps by similarity, and save shared rule groups.",
  },
  impossibleTitle: "Desktop or Android App Needed",
  impossibleBody:
    "Web browsers cannot see installed programs, block an app's internet, manage Admin rights, or run sandboxes. Get the Desktop or Android installer for full protection.",
  tooltips: {
    themeToggle: "Switch between light and dark themes",
    downloadsOpen: "Download native VibeGuard Setup installers for Windows, macOS, Linux, Android, or Web",
    headerUndoAll: "Turn off all active VibeGuard internet blocks, admin overrides, and sandbox wrappers",
    sessionUnlock: "Confirm Windows Admin prompt once so changes happen immediately without asking every click",
    sessionLock: "Lock temporary VibeGuard Admin session",
    closeDialog: "Close this window",
    moreToggle: "Show or hide platform capability details",
    appTierSelect: "Switch between user-installed apps (Programs & Features style), all program folders, or all executables including system helpers",
    checkModeSingle: "Check a single file, folder, website link, or shortcut",
    checkModePrograms: "List and scan programs already installed on your PC",
    browseFile: "Choose a file, installer, shortcut, or archive to check without running it",
    browseFolder: "Choose a folder to scan all files inside it",
    omnibarInput: "Type or paste a website URL (https://...), public GitHub link, or local file/folder path to check",
    scanOmnibar: "Check the pasted website link, GitHub page, or file location",
    toggleDetails: "Show or hide technical file details like hashes and rule IDs",
    exportJson: "Download full machine-readable scan report",
    exportMd: "Download easy-to-read summary report",
    quickSandbox: "Open this program in Safe Sandbox settings",
    quickBlockNet: "Send this program to Internet Control",
    copySha256: "Copy unique file fingerprint (SHA-256)",
    programsSearch: "Filter listed programs by display name, folder, or executable path",
    programsFilter: "Filter programs by scan result status",
    programsSelectAll: "Select or clear every listed program",
    programsScanSelected: "Check every selected program safely",
    programsScanAll: "Check every program shown here",
    programsCancelScan: "Stop the batch check after the current app finishes",
    programsRefresh: "Scan your PC again for newly installed or removed programs",
    programsGroupToggle: "Switch between severity groups and one sorted list",
    programsVtToggle: "Also look up file fingerprints automatically on VirusTotal during batch scans",
    programsScanOne: "Check this program now without opening it",
    programsToggleRow: "Expand or hide findings for this program",
    programsOpenDossier: "Open full inspection details for this program",
    vtOpenReport: "Open this file or web link on VirusTotal in your browser",
    vtCheckHash: "Fetch live VirusTotal vendor detection counts inline",
    vtSubmitUrl: "Ask VirusTotal to scan this web link now and fetch its vendor scores",
    vtApiInput: "Paste your optional free VirusTotal API v3 key so inline vendor scores load automatically",
    vtSaveKey: "Save your optional free VirusTotal API key on this PC",
    vtUploadOpen: "Review options for sharing this local file or folder with VirusTotal",
    clearSelection: "Clear every checked program or rule from your selection",
    controlsProgramSearch: "Search installed programs by name or executable path",
    controlsStatusFilter: "Show all apps, apps blocked online, apps restricted from Admin, blocked in both, or unrestricted apps",
    controlsGroupToggle: "Group apps together by shared Internet and Admin status or view one flat list",
    controlsRefresh: "Reload installed programs, Windows Firewall rules, and Admin status",
    controlsModeNet: "Change Internet access for selected programs",
    controlsModeAdmin: "Change Admin rights for selected programs",
    controlsModeBoth: "Change both Internet access and Admin rights together for selected programs",
    controlsBothBlockLock: "Block Internet and remove Always-Admin privileges together on selected programs",
    controlsBothBlockGrant: "Block Internet while granting temporary Admin rights on selected programs",
    controlsBothAllowRevoke: "Temporarily allow Internet while removing Admin privileges on selected programs",
    netSearchApps: "Filter installed programs by name or executable path",
    netSelectAllApps: "Select or clear all matching programs",
    netManualApp: "Paste or type any program .exe path manually",
    netMediumSelect: "Choose whether firewall rules apply to Wi-Fi, wired Ethernet, mobile data, or all connections",
    netCombinedAdmin: "Optionally remove or grant Admin Rights for selected programs at the same time",
    netBrowse: "Browse for any program executable on your computer",
    netBlock: "Block internet access permanently using Windows Firewall",
    netTempBlock: "Block internet access for the custom time you entered",
    netTempAllow: "Temporarily pause active firewall blocks so selected apps can go online",
    netRuleSearch: "Filter active firewall rules by app name, rule title, or path",
    netRuleFilter: "Switch between blocked apps, timed VibeGuard rules, or all firewall app rules",
    netRefreshRules: "Reload live Windows Firewall rules and timers",
    netSelectAllRules: "Select or clear all matching firewall rules",
    netBatchRuleEnable: "Turn on all selected firewall rules",
    netBatchRuleDisable: "Pause all selected firewall rules",
    netBatchRuleRemove: "Delete all selected firewall rules",
    netToggleRule: "Enable or disable this firewall rule",
    netRemoveRule: "Delete this block rule or restore normal blocked state",
    netPanic: "Emergency switch: block internet access for all apps immediately",
    netUndoAll: "Clear all VibeGuard internet blocks and restore paused rules",
    durationAmount: "Type how many seconds, minutes, or hours this rule should last",
    durationUnit: "Choose seconds, minutes, hours, or permanent duration",
    adminElevate: "Unlock Admin once so VibeGuard does not pop up Windows prompts on every change",
    adminRefresh: "Reload programs and background tasks that have Admin rights",
    adminProgramSearch: "Search installed programs to give temporary Admin rights",
    adminHolderSearch: "Search currently running elevated apps and scheduled tasks",
    adminGrantInput: "Paste or type an executable path to give temporary Admin rights",
    adminCombinedNet: "Optionally block or allow Internet access for these programs at the same time",
    adminLaunchElevated: "Launch the selected app right away with Admin rights once granted",
    adminSelectAllHolders: "Select or clear all listed items",
    adminSelectAllPrograms: "Select or clear all matching programs",
    adminRevokeSelected: "Remove or temporarily pause Admin rights on all selected items",
    adminRevoke: "Remove Admin rights permanently or restart elevated app as a normal user",
    adminTempRevoke: "Turn off Admin rights for the custom time you entered and restore afterward",
    adminRestore: "Put original Admin rights back or end a temporary grant early",
    adminTempGrant: "Give selected program(s) Admin rights using your custom timer above",
    adminFreeze: "Pause this running program cleanly",
    adminStop: "Close this program after confirmation",
    sandboxAppSearch: "Search installed programs to add into this sandbox group",
    sandboxExeInput: "Paste or browse any program executable path to sandbox",
    sandboxRuleName: "Give this sandbox configuration a friendly group name (can hold many apps)",
    sandboxPresetSelect: "Quickly fill recommended isolation rules for offline apps, dev tools, or browsers",
    sandboxTimeLimit: "Auto-close the sandboxed app after N seconds (0 = stay open with no time limit)",
    sandboxMemoryLimit: "Maximum RAM in megabytes the sandboxed app is allowed to use",
    sandboxAllowNet: "Allow outbound internet connections while this app runs inside the sandbox",
    sandboxAllowChild: "Allow the sandboxed app to launch helper apps like cmd.exe or subprocesses",
    sandboxAllowClipboard: "Allow reading or writing text and files on your Windows clipboard",
    sandboxAllowCameraMic: "Allow webcam or microphone access inside the sandbox policy",
    sandboxAllowDevices: "Allow USB drives or attached hardware devices inside the sandbox policy",
    sandboxSharedFolder: "Optional folder path the sandboxed app should start inside",
    sandboxTryIfeo: "Wrap the native .exe permanently so double-clicking it anywhere in Windows runs inside this sandbox",
    sandboxCreateShortcut: "Create a Desktop shortcut labeled (Sandboxed) for safe launching",
    sandboxLaunch: "Open this program once inside the safety sandbox",
    sandboxBrowse: "Browse your PC for another program executable to add",
    sandboxSelectAllApps: "Select all matching installed programs in the current view",
    sandboxStatusFilter: "Filter programs by whether they are already wrapped in a sandbox, permanently wrapped, or unsandboxed",
    sandboxGroupToggle: "Group apps by sandbox status similarity or view one flat list",
    sandboxRulesSearch: "Search saved sandbox groups and wrapped programs by name or path",
    sandboxRulesFilter: "Filter saved sandbox rules by wrap mode or Internet access policy",
    sandboxRulesGroupToggle: "Group saved rules by custom rule name or by shared safety configuration",
    sandboxSaveGroup: "Save these sandbox rules and wrap every selected program cleanly",
    sandboxRunRule: "Start this program inside its sandbox right now",
    sandboxRemoveRule: "Remove sandbox wrapper and shortcuts for this program",
    confirmProceed: "Confirm and apply this change",
    downloadPlatform: "Open installer download link in your browser",
  },
  desktop: {
    confirmTitle: "Please Confirm",
    confirmProceed: "Yes, Apply Change",
  },
  virustotal: {
    heading: "VirusTotal Second Opinion (70+ Antivirus Engines)",
    openReportBtn: "Open on VirusTotal",
    checkHashBtn: "Fetch Scores Here",
    submitUrlBtn: "Scan Link on VirusTotal",
    checkingLabel: "Checking VirusTotal...",
    keyLabel: "VirusTotal API Key (Auto Scores)",
    keyPlaceholder: "Paste free VirusTotal API v3 key (saved on your PC only)",
    saveKeyBtn: "Save Key",
    uploadBtn: "Upload to VirusTotal",
    fileInstructions:
      "Report links and score lookups use the file fingerprint, without sending file bytes. Uploads require a separate choice.",
    urlInstructions:
      "Search for this link on VirusTotal or submit it separately. If the URL scanner opens, paste the link there to start a scan.",
    folderInstructions:
      "A folder has no VirusTotal file report. Upload a ZIP to request a second opinion.",
  },
} as const;

export const NATIVE_DOWNLOAD_LINKS = [
  {
    platform: "Browser (Web)",
    testId: "downloads.browser",
    label: "Open Browser Checker",
    href: "https://dontkwo.github.io/VibeGuard/",
  },
  {
    platform: "Windows",
    testId: "downloads.windows",
    label: "Windows Setup Installer (.exe)",
    href: "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Windows-Setup.exe",
  },
  {
    platform: "macOS",
    testId: "downloads.macos",
    label: "macOS Disk Image (.dmg)",
    href: "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-macOS.dmg",
  },
  {
    platform: "Linux",
    testId: "downloads.linux",
    label: "Linux Installer (.deb)",
    href: "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Linux.deb",
  },
  {
    platform: "Android",
    testId: "downloads.android",
    label: "Android App (.apk)",
    href: "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Android.apk",
  },
] as const;
