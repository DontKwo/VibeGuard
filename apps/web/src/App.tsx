import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Archive,
  Box,
  Download,
  ExternalLink,
  Moon,
  Network,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  UserCheck,
} from "lucide-react";
import { AdminRightsPanel } from "./components/AdminRightsPanel";
import type { BatchProgressState } from "./components/InstalledProgramsPanel";
import { IconCrossfade, MaskRevealDialog, useConfirmPulse } from "./components/MotionPrimitives";
import { NetworkFirewallPanel } from "./components/NetworkFirewallPanel";
import { QuarantinePanel } from "./components/QuarantinePanel";
import { SandboxPanel } from "./components/SandboxPanel";
import { ScannerWorkspace, type CheckMode } from "./components/ScannerWorkspace";
import { fetchPublicGitHubRepo, parseGitHubRepoUrl } from "./lib/githubFetch";
import { exportScanReportJson, exportScanReportMarkdown } from "./lib/reportExport";
import { createRuntimeBridge, type RuntimeBridge } from "./lib/scannerBridge";
import { NATIVE_DOWNLOAD_LINKS, UI_STRINGS } from "./strings";
import type {
  AdminHolderEntry,
  AdminSnapshot,
  ExtrasSnapshot,
  InstalledAppCandidate,
  PlatformCapability,
  SandboxAppRule,
  SandboxInfo,
  ScanReport,
  SystemFirewallRule,
  VirtualFileInput,
  VirusTotalReview,
} from "./types";

type ActiveTab = "check" | "network" | "admin" | "sandbox" | "quarantine";

function VibeGuardLogoMark(): React.ReactElement {
  return (
    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2.5L4 6v5.8c0 5.1 3.4 9.5 8 10.7 4.6-1.2 8-5.6 8-10.7V6l-8-3.5z"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="M9 12.2l2.1 2.1 4.1-4.3"
        stroke="var(--ui-accent)"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

async function readDroppedEntries(items: DataTransferItemList): Promise<{
  singleFile: File | null;
  folderName: string | null;
  folderFiles: File[];
}> {
  const files: File[] = [];
  let folderName: string | null = null;

  const walkEntry = async (entry: FileSystemEntry, prefix: string): Promise<void> => {
    if (entry.isFile) {
      const fileEntry = entry as FileSystemFileEntry;
      const file = await new Promise<File>((resolve, reject) => fileEntry.file(resolve, reject));
      const rel = prefix ? `${prefix}/${file.name}` : file.name;
      Object.defineProperty(file, "webkitRelativePath", { value: rel, configurable: true });
      files.push(file);
    } else if (entry.isDirectory) {
      const dirEntry = entry as FileSystemDirectoryEntry;
      if (!folderName) {
        folderName = dirEntry.name;
      }
      const reader = dirEntry.createReader();
      const children = await new Promise<FileSystemEntry[]>((resolve, reject) =>
        reader.readEntries(resolve, reject),
      );
      for (const child of children) {
        await walkEntry(child, prefix ? `${prefix}/${dirEntry.name}` : dirEntry.name);
      }
    }
  };

  const entries: FileSystemEntry[] = [];
  for (let idx = 0; idx < items.length; idx += 1) {
    const item = items[idx];
    const webkitEntry = item.webkitGetAsEntry?.();
    if (webkitEntry) {
      entries.push(webkitEntry);
    } else {
      const plain = item.getAsFile();
      if (plain) {
        files.push(plain);
      }
    }
  }

  for (const entry of entries) {
    await walkEntry(entry, "");
  }

  if (!folderName && files.length === 1) {
    return { singleFile: files[0], folderName: null, folderFiles: [] };
  }
  return { singleFile: null, folderName: folderName || "dropped-folder", folderFiles: files };
}

export default function App({ bridgeOverride }: { bridgeOverride?: RuntimeBridge }): React.ReactElement {
  const bridge = useMemo(() => bridgeOverride ?? createRuntimeBridge(), [bridgeOverride]);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [activeTab, setActiveTab] = useState<ActiveTab>("check");
  const [checkMode, setCheckMode] = useState<CheckMode>("single");
  const [dragging, setDragging] = useState<boolean>(false);
  const [scanning, setScanning] = useState<boolean>(false);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [lastScannedDiskPath, setLastScannedDiskPath] = useState<string | null>(null);
  const [lastScannedUrl, setLastScannedUrl] = useState<string | null>(null);
  const [omnibarValue, setOmnibarValue] = useState<string>("");
  const [capabilities, setCapabilities] = useState<PlatformCapability[]>([]);
  const [adminSnap, setAdminSnap] = useState<AdminSnapshot | null>(null);
  const [sandboxInfo, setSandboxInfo] = useState<SandboxInfo | null>(null);
  const [extrasSnap, setExtrasSnap] = useState<ExtrasSnapshot | null>(null);
  const [quarantineInputPath, setQuarantineInputPath] = useState<string>("");
  const [netAppPath, setNetAppPath] = useState<string>("");
  const [netMedium, setNetMedium] = useState<string>("all");
  const [netDurationSecs, setNetDurationSecs] = useState<string>("600");
  const [netRules, setNetRules] = useState<SystemFirewallRule[]>([]);
  const [sandboxExe, setSandboxExe] = useState<string>("");
  const [sandboxPreset, setSandboxPreset] = useState<string>("strict_offline");
  const [sandboxAllowNet, setSandboxAllowNet] = useState<boolean>(false);
  const [sandboxAllowChild, setSandboxAllowChild] = useState<boolean>(false);
  const [sandboxCreateShortcut, setSandboxCreateShortcut] = useState<boolean>(true);
  const [sandboxTryIfeo, setSandboxTryIfeo] = useState<boolean>(false);
  const [sandboxAppName, setSandboxAppName] = useState<string>("");
  const [sandboxMemoryMb, setSandboxMemoryMb] = useState<number>(512);
  const [sandboxTimeLimitSecs, setSandboxTimeLimitSecs] = useState<number>(300);
  const [installedApps, setInstalledApps] = useState<InstalledAppCandidate[]>([]);
  const [programResults, setProgramResults] = useState<Record<string, ScanReport>>({});
  const [programVtResults, setProgramVtResults] = useState<Record<string, VirusTotalReview>>({});
  const [scanningProgramPath, setScanningProgramPath] = useState<string | null>(null);
  const [batchProgress, setBatchProgress] = useState<BatchProgressState | null>(null);
  const batchCancelRef = useRef<boolean>(false);
  const [sandboxApps, setSandboxApps] = useState<SandboxAppRule[]>([]);
  const [vtApiKey, setVtApiKey] = useState<string>("");
  const [vtReview, setVtReview] = useState<VirusTotalReview | null>(null);
  const [vtChecking, setVtChecking] = useState<boolean>(false);
  const [pendingConfirm, setPendingConfirm] = useState<{ label: string; run: () => Promise<void> } | null>(null);
  const [downloadsModalOpen, setDownloadsModalOpen] = useState<boolean>(false);
  const { pulseProps, triggerPulse } = useConfirmPulse();

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  const refreshInstalledApps = useCallback(async (): Promise<void> => {
    if (bridge.mode !== "desktop") {
      return;
    }
    try {
      const apps = await bridge.listInstalledApps();
      setInstalledApps(Array.isArray(apps) ? apps : []);
    } catch {
      // Non-fatal candidate discovery error
    }
  }, [bridge]);

  const refreshNetworkRules = useCallback(async (): Promise<void> => {
    if (bridge.mode !== "desktop") {
      return;
    }
    const rules = await bridge.listNetworkRules();
    setNetRules(Array.isArray(rules) ? rules : []);
  }, [bridge]);

  const refreshAdminSnapshot = useCallback(async (): Promise<void> => {
    if (bridge.mode !== "desktop") {
      return;
    }
    const snap = await bridge.getAdminSnapshot();
    setAdminSnap(snap);
  }, [bridge]);

  const refreshQuarantine = useCallback(async (): Promise<void> => {
    if (bridge.mode !== "desktop") {
      return;
    }
    const snap = await bridge.getExtrasSnapshot();
    setExtrasSnap(snap);
  }, [bridge]);

  useEffect(() => {
    let mounted = true;
    bridge
      .getCapabilities()
      .then((caps) => {
        if (mounted) {
          setCapabilities(caps);
        }
      })
      .catch((err: unknown) => {
        if (mounted) {
          setErrorText(err instanceof Error ? err.message : String(err));
        }
      });
    bridge
      .getVtApiKey()
      .then((key) => {
        if (mounted && key) {
          setVtApiKey(key);
        }
      })
      .catch(() => {
        // Ignore optional key read failure
      });
    if (bridge.mode === "desktop") {
      void refreshInstalledApps();
      void refreshNetworkRules().catch(() => {
        // Ignore initial background discovery failure
      });
      void refreshAdminSnapshot().catch(() => {
        // Ignore initial background admin snapshot failure
      });
    }
    return () => {
      mounted = false;
    };
  }, [bridge, refreshInstalledApps, refreshNetworkRules, refreshAdminSnapshot]);

  useEffect(() => {
    if (bridge.mode !== "desktop") {
      return;
    }
    if (activeTab === "network") {
      void refreshNetworkRules().catch((err: unknown) =>
        setErrorText(err instanceof Error ? err.message : String(err)),
      );
    } else if (activeTab === "admin") {
      void refreshAdminSnapshot().catch((err: unknown) =>
        setErrorText(err instanceof Error ? err.message : String(err)),
      );
    } else if (activeTab === "sandbox") {
      bridge
        .getSandboxInfo()
        .then(setSandboxInfo)
        .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
      bridge
        .listSandboxApps()
        .then((rules) => setSandboxApps(Array.isArray(rules) ? rules : []))
        .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
    } else if (activeTab === "quarantine") {
      void refreshQuarantine().catch((err: unknown) =>
        setErrorText(err instanceof Error ? err.message : String(err)),
      );
    }
  }, [bridge, activeTab, refreshNetworkRules, refreshAdminSnapshot, refreshQuarantine]);

  const maybeAutoFetchVirusTotal = useCallback(
    async (scanned: ScanReport, targetUrl: string | null): Promise<void> => {
      const key = vtApiKey.trim();
      if (!key) {
        return;
      }
      setVtChecking(true);
      try {
        const res =
          targetUrl || scanned.detected_type === "web_url"
            ? await bridge.checkVirusTotalUrl(targetUrl || scanned.target_name, key, false)
            : await bridge.checkVirusTotal(scanned.sha256, key);
        setVtReview(res);
      } catch {
        // Keep manual VT actions available if lookup fails
      } finally {
        setVtChecking(false);
      }
    },
    [bridge, vtApiKey],
  );

  const handleScanSingleFile = useCallback(
    async (file: File): Promise<void> => {
      setScanning(true);
      setErrorText(null);
      setVtReview(null);
      setLastScannedUrl(null);
      setLastScannedDiskPath(null);
      try {
        const largeBrowserThreshold = 128 * 1024 * 1024;
        const result =
          bridge.mode === "browser" && file.size > largeBrowserThreshold
            ? await bridge.scanLargeBrowserFile(file)
            : await bridge.scanBytes(file.name, new Uint8Array(await file.arrayBuffer()));
        setReport(result);
        triggerPulse();
        void maybeAutoFetchVirusTotal(result, null);
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        setScanning(false);
      }
    },
    [bridge, maybeAutoFetchVirusTotal, triggerPulse],
  );

  const handleScanPath = useCallback(
    async (pathToScan: string): Promise<void> => {
      const cleaned = pathToScan.trim();
      if (!cleaned) {
        return;
      }
      setScanning(true);
      setErrorText(null);
      setVtReview(null);
      setLastScannedUrl(null);
      try {
        const result = await bridge.scanPath(cleaned);
        setReport(result);
        setLastScannedDiskPath(cleaned);
        triggerPulse();
        void maybeAutoFetchVirusTotal(result, null);
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        setScanning(false);
      }
    },
    [bridge, maybeAutoFetchVirusTotal, triggerPulse],
  );

  const handleScanFolderFiles = useCallback(
    async (folderName: string, fileList: File[]): Promise<void> => {
      setScanning(true);
      setErrorText(null);
      setVtReview(null);
      setLastScannedUrl(null);
      setLastScannedDiskPath(null);
      try {
        const entries: VirtualFileInput[] = [];
        for (const file of fileList.slice(0, 200)) {
          const path = file.webkitRelativePath || file.name;
          if (/(\/|^)(\.git|\.toolchain|\.gradle|node_modules|target|__pycache__|\.venv)(\/|$)/.test(path)) {
            continue;
          }
          const buf = new Uint8Array(await file.arrayBuffer());
          entries.push({ path, data: Array.from(buf) });
        }
        const result = await bridge.scanTree(folderName, entries);
        setReport(result);
        triggerPulse();
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        setScanning(false);
      }
    },
    [bridge, triggerPulse],
  );

  const handleSubmitOmnibar = useCallback(async (): Promise<void> => {
    const raw = omnibarValue.trim();
    if (!raw) {
      return;
    }
    const looksLikeHttp = /^https?:\/\//i.test(raw);
    if (looksLikeHttp) {
      setScanning(true);
      setErrorText(null);
      setVtReview(null);
      setLastScannedDiskPath(null);
      setLastScannedUrl(raw);
      try {
        const gh = parseGitHubRepoUrl(raw);
        let result: ScanReport;
        if (gh) {
          const fetched = await fetchPublicGitHubRepo(raw, (msg) => setStatusNote(msg));
          result = await bridge.scanTree(fetched.rootName, fetched.entries);
          if (fetched.truncatedNote && !result.truncated_reason) {
            result.truncated_reason = fetched.truncatedNote;
          }
          setStatusNote(null);
        } else {
          result = await bridge.scanUrl(raw);
        }
        setReport(result);
        triggerPulse();
        void maybeAutoFetchVirusTotal(result, raw);
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        setScanning(false);
      }
      return;
    }

    await handleScanPath(raw);
  }, [bridge, handleScanPath, maybeAutoFetchVirusTotal, omnibarValue, triggerPulse]);

  const handlePickDesktopTarget = useCallback(async (): Promise<void> => {
    setErrorText(null);
    const picked = await bridge.pickScanTarget();
    if (picked) {
      setOmnibarValue(picked);
      await handleScanPath(picked);
    }
  }, [bridge, handleScanPath]);

  const handleScanOneProgram = useCallback(
    async (app: InstalledAppCandidate): Promise<void> => {
      setScanningProgramPath(app.executable_path);
      setErrorText(null);
      try {
        const res = await bridge.scanPath(app.executable_path);
        setProgramResults((prev) => ({ ...prev, [app.executable_path]: res }));
        if (vtApiKey.trim() && res.sha256) {
          const vt = await bridge.checkVirusTotal(res.sha256, vtApiKey);
          setProgramVtResults((prev) => ({ ...prev, [app.executable_path]: vt }));
        }
        triggerPulse();
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        setScanningProgramPath(null);
      }
    },
    [bridge, triggerPulse, vtApiKey],
  );

  const handleScanProgramBatch = useCallback(
    async (apps: InstalledAppCandidate[], useVt: boolean): Promise<void> => {
      if (apps.length === 0) {
        return;
      }
      batchCancelRef.current = false;
      setErrorText(null);
      setBatchProgress({ done: 0, total: apps.length, active: true, currentName: apps[0].name });

      let completed = 0;
      for (const app of apps) {
        if (batchCancelRef.current) {
          break;
        }
        setScanningProgramPath(app.executable_path);
        setBatchProgress({ done: completed, total: apps.length, active: true, currentName: app.name });
        try {
          const res = await bridge.scanPath(app.executable_path);
          setProgramResults((prev) => ({ ...prev, [app.executable_path]: res }));
          if (useVt && res.sha256) {
            const vt = await bridge.checkVirusTotal(res.sha256, vtApiKey);
            setProgramVtResults((prev) => ({ ...prev, [app.executable_path]: vt }));
          }
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err);
          const fallbackReport: ScanReport = {
            target_name: app.name,
            verdict: "not_fully_checked",
            reasons: [`Scan could not finish cleanly: ${detail}`],
            detected_type: "unknown_binary",
            sha256: "",
            blake3: "",
            size_bytes: 0,
            entropy: 0,
            findings: [],
            binary_info: null,
            android_info: null,
            truncated_reason: detail,
            engine_profile: "desktop_full",
            origin_hint: app.executable_path,
            build_files_detected: [],
          };
          setProgramResults((prev) => ({ ...prev, [app.executable_path]: fallbackReport }));
        }
        completed += 1;
      }

      setScanningProgramPath(null);
      setBatchProgress({ done: completed, total: apps.length, active: false, currentName: "" });
      triggerPulse();
    },
    [bridge, triggerPulse, vtApiKey],
  );

  const handleCheckVirusTotal = async (submitIfMissing: boolean = false): Promise<void> => {
    if (!report) {
      return;
    }
    setVtChecking(true);
    setErrorText(null);
    try {
      const targetUrl = lastScannedUrl || (report.detected_type === "web_url" ? report.target_name : null);
      const res = targetUrl
        ? await bridge.checkVirusTotalUrl(targetUrl, vtApiKey, submitIfMissing)
        : await bridge.checkVirusTotal(report.sha256, vtApiKey);
      setVtReview(res);
      triggerPulse();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setVtChecking(false);
    }
  };

  const handleSaveVtApiKey = async (): Promise<void> => {
    setErrorText(null);
    try {
      await bridge.saveVtApiKey(vtApiKey);
      setStatusNote("Saved VirusTotal API key locally.");
      triggerPulse();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleOpenExternalUrl = (url: string): void => {
    void bridge
      .openExternalUrl(url)
      .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
  };

  const activeBlockedCount = useMemo(
    () => netRules.filter((r) => r.enabled && r.action === "block").length,
    [netRules],
  );

  const navItems: Array<{
    id: ActiveTab;
    testId: string;
    label: string;
    tip: string;
    Icon: typeof Shield;
  }> = [
    {
      id: "check",
      testId: "nav.check",
      label: UI_STRINGS.tabs.check,
      tip: "Scan files, shortcuts, URLs, folders, or installed programs",
      Icon: ShieldCheck,
    },
    {
      id: "network",
      testId: "nav.network",
      label: UI_STRINGS.tabs.network,
      tip: "Inspect Windows Firewall rules and manage permanent or temporary blocks and allows",
      Icon: Network,
    },
    {
      id: "admin",
      testId: "nav.admin",
      label: UI_STRINGS.tabs.admin,
      tip: "Revoke, temporarily revoke, or temporarily grant Admin rights",
      Icon: UserCheck,
    },
    {
      id: "sandbox",
      testId: "nav.sandbox",
      label: UI_STRINGS.tabs.sandbox,
      tip: "Launch apps inside sandboxes and configure always-sandbox wrappers",
      Icon: Box,
    },
    {
      id: "quarantine",
      testId: "nav.quarantine",
      label: UI_STRINGS.tabs.quarantine,
      tip: "Scan Downloads folder and manage quarantined files",
      Icon: Archive,
    },
  ];

  return (
    <div className="min-h-screen bg-[var(--ui-bg)] text-[var(--ui-text)] md:flex">
      <aside className="flex flex-col justify-between border-b border-[var(--ui-border)] bg-[var(--ui-sidebar)] p-4 md:sticky md:top-0 md:h-screen md:w-60 md:shrink-0 md:border-r md:border-b-0">
        <div className="space-y-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <div
                className="flex h-9 w-9 items-center justify-center rounded-xl"
                style={{ backgroundColor: "var(--ui-accent-soft)", color: "var(--ui-text)" }}
              >
                <VibeGuardLogoMark />
              </div>
              <div>
                <h1 className="m-0 text-base font-bold leading-tight">{UI_STRINGS.appName}</h1>
                <div className="text-xs text-[var(--ui-muted)]">
                  {bridge.mode === "browser" ? UI_STRINGS.subtitleBrowser : UI_STRINGS.subtitleDesktop}
                </div>
              </div>
            </div>
          </div>

          <nav className="flex flex-wrap gap-1.5 md:flex-col" aria-label="Primary controls">
            <button
              type="button"
              data-testid="nav.check"
              aria-pressed={activeTab === "check"}
              title={navItems[0].tip}
              onClick={(): void => setActiveTab("check")}
              className={
                activeTab === "check"
                  ? "ui-btn-primary justify-start border-0 md:w-full"
                  : "justify-start border-0 text-[var(--ui-muted)] md:w-full"
              }
            >
              <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{UI_STRINGS.tabs.check}</span>
            </button>
            <button
              type="button"
              data-testid="nav.network"
              aria-pressed={activeTab === "network"}
              title={navItems[1].tip}
              onClick={(): void => setActiveTab("network")}
              className={
                activeTab === "network"
                  ? "ui-btn-primary justify-start border-0 md:w-full"
                  : "justify-start border-0 text-[var(--ui-muted)] md:w-full"
              }
            >
              <Network className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{UI_STRINGS.tabs.network}</span>
            </button>
            <button
              type="button"
              data-testid="nav.admin"
              aria-pressed={activeTab === "admin"}
              title={navItems[2].tip}
              onClick={(): void => setActiveTab("admin")}
              className={
                activeTab === "admin"
                  ? "ui-btn-primary justify-start border-0 md:w-full"
                  : "justify-start border-0 text-[var(--ui-muted)] md:w-full"
              }
            >
              <UserCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{UI_STRINGS.tabs.admin}</span>
            </button>
            <button
              type="button"
              data-testid="nav.sandbox"
              aria-pressed={activeTab === "sandbox"}
              title={navItems[3].tip}
              onClick={(): void => setActiveTab("sandbox")}
              className={
                activeTab === "sandbox"
                  ? "ui-btn-primary justify-start border-0 md:w-full"
                  : "justify-start border-0 text-[var(--ui-muted)] md:w-full"
              }
            >
              <Box className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{UI_STRINGS.tabs.sandbox}</span>
            </button>
            <button
              type="button"
              data-testid="nav.quarantine"
              aria-pressed={activeTab === "quarantine"}
              title={navItems[4].tip}
              onClick={(): void => setActiveTab("quarantine")}
              className={
                activeTab === "quarantine"
                  ? "ui-btn-primary justify-start border-0 md:w-full"
                  : "justify-start border-0 text-[var(--ui-muted)] md:w-full"
              }
            >
              <Archive className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{UI_STRINGS.tabs.quarantine}</span>
            </button>
          </nav>
        </div>

        <div className="mt-4 space-y-2 border-t border-[var(--ui-border)] pt-4">
          {bridge.mode === "desktop" && (
            <div className="rounded-xl bg-[var(--ui-surface-2)] px-3 py-2 text-xs text-[var(--ui-muted)] ui-selectable-text">
              <div>Firewall blocks: {activeBlockedCount}</div>
              <div>
                Rights: {adminSnap?.is_app_elevated ? "Administrator" : "Standard (UAC auto)"}
              </div>
            </div>
          )}

          <div className="flex flex-col gap-2">
            <button
              type="button"
              data-testid="theme.toggle"
              aria-label={UI_STRINGS.themeToggleAria}
              title={UI_STRINGS.tooltips.themeToggle}
              onClick={(): void => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
              className="w-full justify-start whitespace-nowrap"
            >
              <IconCrossfade
                active={theme === "dark"}
                whenActive={<Sun className="h-4 w-4 shrink-0" aria-hidden="true" />}
                whenIdle={<Moon className="h-4 w-4 shrink-0" aria-hidden="true" />}
                label={UI_STRINGS.themeToggleAria}
              />
              <span>{theme === "dark" ? `${UI_STRINGS.themeLightLabel} mode` : `${UI_STRINGS.themeDarkLabel} mode`}</span>
            </button>

            {bridge.mode === "browser" ? (
              <button
                type="button"
                data-testid="downloads.open"
                title={UI_STRINGS.tooltips.downloadsOpen}
                onClick={(): void => setDownloadsModalOpen(true)}
                className="ui-btn-primary w-full justify-start whitespace-nowrap"
              >
                <Download className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{UI_STRINGS.downloadBtnLabel}</span>
              </button>
            ) : (
              <button
                type="button"
                data-testid="header.undo_all"
                title={UI_STRINGS.tooltips.headerUndoAll}
                onClick={(): void => {
                  void bridge
                    .undoAll()
                    .then((cleared) => setStatusNote(`Cleared ${cleared} active VibeGuard rule(s).`))
                    .catch((err: unknown) =>
                      setErrorText(err instanceof Error ? err.message : String(err)),
                    );
                }}
                className="w-full justify-start whitespace-nowrap"
              >
                <RotateCcw className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Undo all rules</span>
              </button>
            )}
          </div>
        </div>
      </aside>

      <main className="min-w-0 flex-1 p-5 md:p-8">
        <div className="mx-auto max-w-5xl space-y-5">
          {bridge.mode === "browser" && (
            <div
              className="rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface)] px-4 py-3 text-xs text-[var(--ui-muted)] ui-selectable-text"
              role="note"
            >
              <strong className="text-[var(--ui-text)]">{UI_STRINGS.browserNoticeTitle}:</strong>{" "}
              {UI_STRINGS.browserNoticeBody}
            </div>
          )}

          {statusNote && (
            <div
              role="status"
              className="rounded-xl border px-4 py-3 text-sm ui-selectable-text"
              style={{
                borderColor: "var(--ui-success)",
                backgroundColor: "var(--ui-success-soft)",
              }}
            >
              {statusNote}
            </div>
          )}

          {errorText && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border px-4 py-3 text-sm ui-selectable-text"
              style={{
                borderColor: "var(--ui-danger)",
                backgroundColor: "var(--ui-danger-soft)",
                color: "var(--ui-danger)",
              }}
            >
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{errorText}</span>
            </div>
          )}

          {activeTab === "check" && (
            <ScannerWorkspace
              mode={bridge.mode}
              checkMode={checkMode}
              onChangeCheckMode={(next: CheckMode): void => {
                setCheckMode(next);
                if (next === "programs" && bridge.mode === "desktop" && installedApps.length === 0) {
                  void refreshInstalledApps();
                }
              }}
              dragging={dragging}
              scanning={scanning}
              report={report}
              lastScannedDiskPath={lastScannedDiskPath}
              lastScannedUrl={lastScannedUrl}
              omnibarValue={omnibarValue}
              onChangeOmnibar={setOmnibarValue}
              capabilities={capabilities}
              installedApps={installedApps}
              programResults={programResults}
              programVtResults={programVtResults}
              scanningProgramPath={scanningProgramPath}
              batchProgress={batchProgress}
              vtApiKey={vtApiKey}
              onChangeVtApiKey={setVtApiKey}
              vtReview={vtReview}
              vtChecking={vtChecking}
              pulseProps={pulseProps}
              onDropFiles={async (items): Promise<void> => {
                const parsed = await readDroppedEntries(items);
                if (parsed.singleFile) {
                  await handleScanSingleFile(parsed.singleFile);
                } else if (parsed.folderFiles.length > 0 && parsed.folderName) {
                  await handleScanFolderFiles(parsed.folderName, parsed.folderFiles);
                }
              }}
              onDragStateChange={setDragging}
              onPickSingleFile={handleScanSingleFile}
              onPickFolderFiles={handleScanFolderFiles}
              onPickDesktopTarget={handlePickDesktopTarget}
              onSubmitOmnibar={handleSubmitOmnibar}
              onCheckVirusTotal={(): Promise<void> => handleCheckVirusTotal(false)}
              onSubmitVtUrl={(): Promise<void> => handleCheckVirusTotal(true)}
              onSaveVtApiKey={handleSaveVtApiKey}
              onOpenExternalUrl={handleOpenExternalUrl}
              onExportJson={exportScanReportJson}
              onExportMd={exportScanReportMarkdown}
              onOpenDownloadsModal={(): void => setDownloadsModalOpen(true)}
              onSendToSandbox={(exePath, appName): void => {
                setSandboxExe(exePath);
                setSandboxAppName(appName);
                setActiveTab("sandbox");
              }}
              onSendToNetwork={(exePath): void => {
                setNetAppPath(exePath);
                setActiveTab("network");
              }}
              onQuarantineReport={(exePath, reason): void =>
                setPendingConfirm({
                  label: `Move ${exePath} into non-executable encrypted quarantine storage?`,
                  run: async (): Promise<void> => {
                    const rec = await bridge.quarantineFile(exePath, reason);
                    setStatusNote(`Quarantined to ${rec.vault_path}`);
                  },
                })
              }
              onRefreshPrograms={(): void => {
                void refreshInstalledApps();
              }}
              onScanOneProgram={handleScanOneProgram}
              onScanProgramBatch={handleScanProgramBatch}
              onCancelBatch={(): void => {
                batchCancelRef.current = true;
              }}
              onSelectProgramDossier={(rep, exePath): void => {
                setReport(rep);
                setLastScannedDiskPath(exePath);
                setOmnibarValue(exePath);
                setCheckMode("single");
              }}
            />
          )}

          {activeTab !== "check" && bridge.mode === "browser" && (
            <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-8 text-center">
              <Shield className="mx-auto mb-3 h-10 w-10 text-[var(--ui-muted)]" aria-hidden="true" />
              <h2 className="m-0 text-lg font-semibold">{UI_STRINGS.impossibleTitle}</h2>
              <p className="mx-auto mt-2 max-w-lg text-sm text-[var(--ui-muted)] ui-selectable-text">
                {UI_STRINGS.impossibleBody}
              </p>
              <div className="mt-5">
                <button
                  type="button"
                  data-testid="browser.open_downloads"
                  className="ui-btn-primary"
                  title={UI_STRINGS.tooltips.downloadsOpen}
                  onClick={(): void => setDownloadsModalOpen(true)}
                >
                  <Download className="h-4 w-4" aria-hidden="true" />
                  <span>{UI_STRINGS.downloadBtnLabel}</span>
                </button>
              </div>
            </div>
          )}

          {activeTab === "network" && bridge.mode === "desktop" && (
            <NetworkFirewallPanel
              appPath={netAppPath}
              onChangeAppPath={setNetAppPath}
              medium={netMedium}
              onChangeMedium={setNetMedium}
              durationSecs={netDurationSecs}
              onChangeDurationSecs={setNetDurationSecs}
              installedApps={installedApps}
              rules={netRules}
              onBrowseExe={async (): Promise<void> => {
                const picked = await bridge.pickExecutable();
                if (picked) {
                  setNetAppPath(picked);
                }
              }}
              onApplyBlock={async (secs): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.applyNetworkBlock(
                  `rule-${Date.now()}`,
                  netAppPath,
                  netMedium,
                  secs,
                );
                setStatusNote(msg);
                await refreshNetworkRules();
                triggerPulse();
              }}
              onApplyTempAllow={async (secs): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.applyTempAllow(`allow-${Date.now()}`, netAppPath, secs);
                setStatusNote(msg);
                await refreshNetworkRules();
                triggerPulse();
              }}
              onToggleRule={async (ruleName, enable): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.toggleOsFirewallRule(ruleName, enable);
                setStatusNote(msg);
                await refreshNetworkRules();
              }}
              onRemoveRule={async (ruleName, policyId): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.removeOsFirewallRule(ruleName, policyId);
                setStatusNote(msg);
                await refreshNetworkRules();
              }}
              onRefreshRules={refreshNetworkRules}
              onPanicLockdown={(): void =>
                setPendingConfirm({
                  label: "Block all non-loopback outbound traffic across OS firewall profiles?",
                  run: async (): Promise<void> => {
                    const msg = await bridge.setPanicLockdown(true);
                    setStatusNote(msg);
                    await refreshNetworkRules();
                  },
                })
              }
              onUndoAll={async (): Promise<void> => {
                const cleared = await bridge.undoAll();
                setStatusNote(`Cleared ${cleared} active VibeGuard rule(s).`);
                await refreshNetworkRules();
              }}
            />
          )}

          {activeTab === "admin" && bridge.mode === "desktop" && (
            <AdminRightsPanel
              snapshot={adminSnap}
              installedApps={installedApps}
              onRefresh={refreshAdminSnapshot}
              onRequestElevation={async (): Promise<void> => {
                await bridge.requestAppElevation();
                setStatusNote("Opened elevated VibeGuard window via UAC.");
              }}
              onBrowseExecutable={(): Promise<string | null> => bridge.pickExecutable()}
              onRevokeHolder={async (holder: AdminHolderEntry, durationSecs): Promise<void> => {
                setErrorText(null);
                const target = holder.executable_path || holder.detail;
                const msg = await bridge.revokeAdminHolder(
                  holder.kind,
                  holder.scope,
                  target,
                  holder.pid,
                  durationSecs,
                );
                setStatusNote(msg);
                await refreshAdminSnapshot();
              }}
              onRestoreHolder={async (holder: AdminHolderEntry): Promise<void> => {
                setErrorText(null);
                const target = holder.executable_path || holder.detail;
                const msg = await bridge.restoreAdminHolder(
                  holder.id,
                  holder.kind,
                  holder.detail,
                  target,
                );
                setStatusNote(msg);
                await refreshAdminSnapshot();
              }}
              onGrantTempAdmin={async (exePath, durationSecs, launchNow): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.grantAdminTemp(exePath, durationSecs, launchNow);
                setStatusNote(msg);
                await refreshAdminSnapshot();
              }}
              onFreezePid={async (pid, name): Promise<void> => {
                setPendingConfirm({
                  label: `Suspend elevated process ${name} (PID ${pid})?`,
                  run: async (): Promise<void> => {
                    await bridge.mutateGroup("freeze", [pid]);
                    setStatusNote(`Suspended PID ${pid}.`);
                    await refreshAdminSnapshot();
                  },
                });
              }}
              onStopPid={async (pid, name): Promise<void> => {
                setPendingConfirm({
                  label: `Terminate elevated process ${name} (PID ${pid})?`,
                  run: async (): Promise<void> => {
                    await bridge.mutateGroup("stop", [pid]);
                    setStatusNote(`Terminated PID ${pid}.`);
                    await refreshAdminSnapshot();
                  },
                });
              }}
            />
          )}

          {activeTab === "sandbox" && bridge.mode === "desktop" && (
            <SandboxPanel
              sandboxInfo={sandboxInfo}
              installedApps={installedApps}
              sandboxApps={sandboxApps}
              sandboxExe={sandboxExe}
              onChangeExe={setSandboxExe}
              sandboxAppName={sandboxAppName}
              onChangeAppName={setSandboxAppName}
              sandboxPreset={sandboxPreset}
              onChangePreset={setSandboxPreset}
              allowNet={sandboxAllowNet}
              onChangeAllowNet={setSandboxAllowNet}
              allowChild={sandboxAllowChild}
              onChangeAllowChild={setSandboxAllowChild}
              createShortcut={sandboxCreateShortcut}
              onChangeCreateShortcut={setSandboxCreateShortcut}
              tryIfeo={sandboxTryIfeo}
              onChangeTryIfeo={setSandboxTryIfeo}
              memoryMb={sandboxMemoryMb}
              onChangeMemoryMb={setSandboxMemoryMb}
              timeLimitSecs={sandboxTimeLimitSecs}
              onChangeTimeLimitSecs={setSandboxTimeLimitSecs}
              onBrowseExe={async (): Promise<void> => {
                const picked = await bridge.pickExecutable();
                if (picked) {
                  setSandboxExe(picked);
                  const parts = picked.split(/[/\\]/);
                  const stem = (parts[parts.length - 1] || "App").replace(/\.[^.]+$/, "");
                  if (!sandboxAppName.trim()) {
                    setSandboxAppName(stem);
                  }
                }
              }}
              onLaunchOnce={async (): Promise<void> => {
                setErrorText(null);
                const pid = await bridge.launchSandboxed(sandboxExe, sandboxPreset, sandboxAllowNet);
                setStatusNote(`Launched sandboxed process PID ${pid}`);
                triggerPulse();
              }}
              onSaveRule={async (): Promise<void> => {
                setErrorText(null);
                const res = await bridge.saveSandboxApp({
                  id: `app-${Date.now()}`,
                  app_name: sandboxAppName.trim(),
                  executable_path: sandboxExe.trim(),
                  preset: sandboxPreset,
                  allow_network: sandboxAllowNet,
                  allow_camera_mic: false,
                  allow_clipboard: sandboxPreset === "browser_document",
                  allow_child_processes: sandboxAllowChild,
                  memory_limit_mb: sandboxMemoryMb,
                  time_limit_secs: sandboxTimeLimitSecs > 0 ? sandboxTimeLimitSecs : null,
                  shared_folder: null,
                  create_desktop_shortcut: sandboxCreateShortcut,
                  try_ifeo_intercept: sandboxTryIfeo,
                });
                setStatusNote(res.status_note);
                setSandboxApps(await bridge.listSandboxApps());
                triggerPulse();
              }}
              onLaunchRule={async (rule): Promise<void> => {
                const pid = await bridge.launchSandboxApp(rule.id);
                setStatusNote(`Launched ${rule.app_name} inside sandbox wrapper (PID ${pid}).`);
              }}
              onRemoveRule={async (rule): Promise<void> => {
                await bridge.removeSandboxApp(rule.id);
                setSandboxApps(await bridge.listSandboxApps());
                setStatusNote(`Removed always-sandbox wrapper for ${rule.app_name}.`);
              }}
            />
          )}

          {activeTab === "quarantine" && bridge.mode === "desktop" && (
            <QuarantinePanel
              snapshot={extrasSnap}
              quarantinePath={quarantineInputPath}
              onChangeQuarantinePath={setQuarantineInputPath}
              onBrowseFile={async (): Promise<void> => {
                const picked = await bridge.pickScanTarget();
                if (picked) {
                  setQuarantineInputPath(picked);
                }
              }}
              onQuarantineFile={async (): Promise<void> => {
                const rec = await bridge.quarantineFile(quarantineInputPath.trim(), "Manual quarantine");
                setStatusNote(`Quarantined ${rec.original_path}.`);
                setQuarantineInputPath("");
                await refreshQuarantine();
              }}
              onRestoreItem={async (id): Promise<void> => {
                const dest = await bridge.restoreQuarantine(id);
                setStatusNote(`Restored quarantined file to ${dest}.`);
                await refreshQuarantine();
              }}
              onScanDownloads={(dir): void => {
                setActiveTab("check");
                setCheckMode("single");
                setOmnibarValue(dir);
                void handleScanPath(dir);
              }}
              onRefresh={refreshQuarantine}
            />
          )}
        </div>
      </main>

      <MaskRevealDialog
        open={pendingConfirm !== null}
        title={UI_STRINGS.desktop.confirmTitle}
        closeLabel={UI_STRINGS.closeLabel}
        closeTooltip={UI_STRINGS.tooltips.closeDialog}
        onClose={(): void => setPendingConfirm(null)}
      >
        <div className="space-y-4">
          <p className="m-0 text-sm ui-selectable-text">{pendingConfirm?.label}</p>
          <button
            type="button"
            data-testid="confirm.proceed"
            className="ui-btn-danger"
            title={UI_STRINGS.tooltips.confirmProceed}
            onClick={(): void => {
              const target = pendingConfirm;
              setPendingConfirm(null);
              if (target) {
                void target.run().catch((err: unknown) =>
                  setErrorText(err instanceof Error ? err.message : String(err)),
                );
              }
            }}
          >
            {UI_STRINGS.desktop.confirmProceed}
          </button>
        </div>
      </MaskRevealDialog>

      {bridge.mode === "browser" && (
        <MaskRevealDialog
          open={downloadsModalOpen}
          title={UI_STRINGS.downloadsHeading}
          closeLabel={UI_STRINGS.closeLabel}
          closeTooltip={UI_STRINGS.tooltips.closeDialog}
          onClose={(): void => setDownloadsModalOpen(false)}
        >
          <div className="space-y-2">
            <a
              data-testid="downloads.browser"
              href={NATIVE_DOWNLOAD_LINKS[0].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn w-full justify-between"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[0].platform}</span>
              <span className="flex items-center gap-1.5 text-xs text-[var(--ui-muted)]">
                {NATIVE_DOWNLOAD_LINKS[0].label}
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </a>
            <a
              data-testid="downloads.windows"
              href={NATIVE_DOWNLOAD_LINKS[1].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn w-full justify-between"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[1].platform}</span>
              <span className="flex items-center gap-1.5 text-xs text-[var(--ui-muted)]">
                {NATIVE_DOWNLOAD_LINKS[1].label}
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </a>
            <a
              data-testid="downloads.macos"
              href={NATIVE_DOWNLOAD_LINKS[2].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn w-full justify-between"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[2].platform}</span>
              <span className="flex items-center gap-1.5 text-xs text-[var(--ui-muted)]">
                {NATIVE_DOWNLOAD_LINKS[2].label}
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </a>
            <a
              data-testid="downloads.linux"
              href={NATIVE_DOWNLOAD_LINKS[3].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn w-full justify-between"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[3].platform}</span>
              <span className="flex items-center gap-1.5 text-xs text-[var(--ui-muted)]">
                {NATIVE_DOWNLOAD_LINKS[3].label}
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </a>
            <a
              data-testid="downloads.android"
              href={NATIVE_DOWNLOAD_LINKS[4].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn w-full justify-between"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[4].platform}</span>
              <span className="flex items-center gap-1.5 text-xs text-[var(--ui-muted)]">
                {NATIVE_DOWNLOAD_LINKS[4].label}
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </span>
            </a>
          </div>
        </MaskRevealDialog>
      )}
    </div>
  );
}
