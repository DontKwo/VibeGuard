import type { ScanDepth, ScanToolConfig } from "./types";

export function defaultScanToolConfig(depth: ScanDepth = "medium"): ScanToolConfig {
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
    case "deep":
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
    case "medium":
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
        use_circl_hashlookup: false,
        use_osv_dev: false,
        use_virustotal: false,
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
    help: "Recommended. Also opens archives safely, checks publisher certificates, and runs Windows Defender or ClamAV.",
  },
  deep: {
    label: "Deep Scan",
    help: "Uses every built-in and external checker, including known-good software lookup, dependency CVE lookup, and VirusTotal.",
  },
  custom: {
    label: "Custom Tools",
    help: "Pick exactly which built-in checks and outside antivirus or cloud lookup tools to run.",
  },
};

export const SANDBOX_STRENGTH_LABELS: Record<string, { title: string; detail: string }> = {
  app_container_restricted: {
    title: "Windows Protective Sandbox",
    detail:
      "Blocks Admin rights, limits memory, adds auto-close timers, isolates clipboard copy/paste, and blocks internet via Windows Firewall.",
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
  downloadsHeading: "Download VibeGuard Apps",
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
    network: "Internet Control",
    admin: "Admin Rights",
    sandbox: "Safe Sandbox",
    quarantine: "Safe Vault",
  },
  verdicts: {
    known_malicious: "Known malicious",
    suspicious: "Suspicious",
    no_threats_found: "No threats found",
    not_fully_checked: "Not fully checked",
  },
  pageGuides: {
    checkSingle:
      "How to use: Drop any file or folder above, or paste a website link. Choose Quick, Balanced, Deep, or pick individual checking tools below.",
    checkPrograms:
      "How to use: Search all programs installed on your PC, check the ones you want (or Select All), and scan them together without launching anything.",
    network:
      "How to use: Select one or many apps to block from the internet permanently or for a custom time you type in. You can also pause existing Windows blocks temporarily, or update Admin Rights at the same time.",
    admin:
      "How to use: See which programs and background tasks have Administrator control. Turn off permanent admin access, remove access for a custom time, or grant temporary admin rights, and unlock Admin once so Windows does not ask every click.",
    sandbox:
      "How to use: Run questionable programs inside a locked safety bubble so they cannot reach the internet, gain Admin rights, read your clipboard, or stay open forever. Add one or many programs to share the same sandbox rules, and optionally wrap the normal .exe so it always opens sandboxed.",
    quarantine:
      "How to use: Checking files only looks at them to warn you. Safe Vault goes further: it locks suspicious files inside a sealed vault folder so Windows cannot open or run them by accident. You can restore any file whenever you want.",
  },
  impossibleTitle: "Desktop or Android App Needed",
  impossibleBody:
    "Web browsers cannot see installed programs, block an app's internet, manage Admin rights, or run sandboxes. Get the Desktop or Android version for full protection.",
  tooltips: {
    themeToggle: "Switch between light and dark themes",
    downloadsOpen: "Download VibeGuard for Windows, macOS, Linux, Android, or Web",
    headerUndoAll: "Turn off all active VibeGuard internet blocks, admin overrides, and sandbox wrappers",
    sessionUnlock: "Confirm Windows Admin prompt once so changes happen immediately without asking every click",
    sessionLock: "Lock temporary VibeGuard Admin session",
    closeDialog: "Close this window",
    moreToggle: "Show or hide platform capability details",
    checkModeSingle: "Check a single file, folder, website link, or shortcut",
    checkModePrograms: "List and scan programs already installed on your PC",
    browseFile: "Choose a file, installer, shortcut, or archive to check without running it",
    browseFolder: "Choose a folder to scan all files inside it",
    scanOmnibar: "Check the pasted website link, GitHub page, or file location",
    toggleDetails: "Show or hide technical file details like hashes and rule IDs",
    exportJson: "Download full machine-readable scan report",
    exportMd: "Download easy-to-read summary report",
    quickSandbox: "Open this program in Safe Sandbox settings",
    quickBlockNet: "Send this program to Internet Control",
    quickQuarantine: "Lock this file away inside Safe Vault so it cannot run",
    copySha256: "Copy unique file fingerprint (SHA-256)",
    programsSelectAll: "Select or clear every listed program",
    programsScanSelected: "Check every selected program safely",
    programsScanAll: "Check every program shown here",
    programsCancelScan: "Stop the batch check after the current app finishes",
    programsRefresh: "Scan your PC again for newly installed or removed programs",
    programsGroupToggle: "Switch between severity groups and one sorted list",
    programsVtToggle: "Also check file fingerprints on VirusTotal during the scan",
    programsScanOne: "Check this program now",
    programsToggleRow: "Expand or hide findings for this program",
    programsOpenDossier: "Open full inspection details for this program",
    vtOpenReport: "Open the independent VirusTotal security page in your browser",
    vtCheckHash: "Look up vendor scores using your optional saved API key (never uploads files)",
    vtSubmitUrl: "Ask VirusTotal to check this website link",
    vtSaveKey: "Save your optional free VirusTotal API key on this PC",
    vtUploadOpen: "Open VirusTotal in your browser if you want to upload the file manually",
    netSelectAllApps: "Select or clear all matching programs",
    netApplySelected: "Apply chosen internet and optional admin changes to all selected programs at once",
    netBrowse: "Browse for any program executable on your computer",
    netBlock: "Block internet access permanently using Windows Firewall",
    netTempBlock: "Block internet access for the custom time you entered",
    netTempAllow: "Temporarily pause active firewall blocks so selected apps can go online",
    netSelectAllRules: "Select or clear all matching firewall rules",
    netBatchRuleEnable: "Turn on all selected firewall rules",
    netBatchRuleDisable: "Pause all selected firewall rules",
    netBatchRuleRemove: "Delete all selected firewall rules",
    netToggleRule: "Enable or disable this firewall rule",
    netRemoveRule: "Delete this block rule or restore normal blocked state",
    netPanic: "Emergency switch: block internet access for all apps immediately",
    netUndoAll: "Clear all VibeGuard internet blocks and restore paused rules",
    adminElevate: "Unlock Admin once so VibeGuard does not pop up Windows prompts on every change",
    adminRefresh: "Reload programs and background tasks that have Admin rights",
    adminSelectAllHolders: "Select or clear all listed items",
    adminSelectAllPrograms: "Select or clear all matching programs",
    adminRevokeSelected: "Remove or temporarily pause Admin rights on all selected items",
    adminGrantSelected: "Grant temporary Admin rights to all selected programs for your custom time",
    adminRevoke: "Remove Admin rights permanently or restart elevated app as a normal user",
    adminTempRevoke: "Turn off Admin rights for the custom time you entered and restore afterward",
    adminRestore: "Put original Admin rights back or end a temporary grant early",
    adminTempGrant: "Give this program Admin rights for the custom time you entered",
    adminFreeze: "Pause this running program cleanly",
    adminStop: "Close this program after confirmation",
    sandboxLaunch: "Open this program once inside the safety sandbox",
    sandboxBrowse: "Browse your PC for another program executable to add",
    sandboxBrowseFolder: "Pick a folder the sandboxed program is allowed to access",
    sandboxSelectAllApps: "Select or clear matching installed programs to add to this rule",
    sandboxSaveGroup: "Save these sandbox rules and wrap every selected program cleanly",
    sandboxRunRule: "Start this program inside its sandbox right now",
    sandboxRemoveRule: "Remove sandbox wrapper and shortcuts for this program",
    quarantineRefresh: "Refresh Downloads folder count and Safe Vault contents",
    quarantineScanDownloads: "Check everything inside your Downloads folder",
    quarantineFileBtn: "Lock the chosen file into Safe Vault so nothing can run it",
    quarantineRestoreBtn: "Unlock and return this file to its original folder",
    confirmProceed: "Confirm and apply this change",
    downloadPlatform: "Open download link in browser",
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
    keyLabel: "Optional VirusTotal API Key",
    keyPlaceholder: "Paste free VirusTotal API v3 key (saved on your PC only)",
    saveKeyBtn: "Save Key",
    uploadBtn: "Open VirusTotal Website",
    fileInstructions:
      "VibeGuard never uploads your files. Click Open on VirusTotal to see what 70+ antivirus vendors say about this exact file fingerprint.",
    urlInstructions:
      "Click Open on VirusTotal to see domain & phishing checks for this web link, or fetch vendor counts inline if you added a key.",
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
    label: "Windows Installer / App",
    href: "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Windows.exe",
  },
  {
    platform: "macOS",
    testId: "downloads.macos",
    label: "macOS App Archive",
    href: "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-macOS.zip",
  },
  {
    platform: "Linux",
    testId: "downloads.linux",
    label: "Linux App Archive",
    href: "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Linux.tar.gz",
  },
  {
    platform: "Android",
    testId: "downloads.android",
    label: "Android App (APK)",
    href: "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Android.apk",
  },
] as const;
