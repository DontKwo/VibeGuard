import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { InstalledProgramsPanel, type BatchProgressState } from "./components/InstalledProgramsPanel";
import {
  ExpandMorph,
  IconCrossfade,
  MaskRevealDialog,
  MoreOptionsMenu,
  RubberBandScroll,
  WheelSafeNumberInput,
  useConfirmPulse,
} from "./components/MotionPrimitives";
import { ProcessTreeView } from "./components/ProcessTreeView";
import { fetchPublicGitHubRepo } from "./lib/githubFetch";
import { exportScanReportJson, exportScanReportMarkdown } from "./lib/reportExport";
import { createRuntimeBridge, type RuntimeBridge } from "./lib/scannerBridge";
import { buildVirusTotalFileUrl, buildVirusTotalSearchUrl } from "./lib/virustotal";
import { NATIVE_DOWNLOAD_LINKS, UI_STRINGS } from "./strings";
import type {
  AdminSnapshot,
  ExtrasSnapshot,
  InstalledAppCandidate,
  NetworkRuleRecord,
  PlatformCapability,
  ProcessEntry,
  ProcessGroup,
  ProcessTreeNode,
  SandboxAppRule,
  SandboxInfo,
  ScanReport,
  SeverityKind,
  VerdictKind,
  VirtualFileInput,
  VirusTotalReview,
} from "./types";

type ActiveTab = "check" | "network" | "processes" | "admin" | "sandbox" | "extras";
type CheckMode = "single" | "programs";

const SEVERITY_ORDER: Record<SeverityKind, number> = {
  malicious: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function verdictTone(verdict: VerdictKind): "malicious" | "suspicious" | "clean" | "partial" {
  switch (verdict) {
    case "known_malicious":
      return "malicious";
    case "suspicious":
      return "suspicious";
    case "no_threats_found":
      return "clean";
    case "not_fully_checked":
      return "partial";
  }
}

function SunSvg(): React.ReactElement {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
    </svg>
  );
}

function MoonSvg(): React.ReactElement {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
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
  const [manualPath, setManualPath] = useState<string>("");
  const [repoUrl, setRepoUrl] = useState<string>("");
  const [capabilities, setCapabilities] = useState<PlatformCapability[]>([]);
  const [processes, setProcesses] = useState<ProcessEntry[]>([]);
  const [groups, setGroups] = useState<ProcessGroup[]>([]);
  const [processTree, setProcessTree] = useState<ProcessTreeNode[]>([]);
  const [procView, setProcView] = useState<"groups" | "tree">("groups");
  const [procFilter, setProcFilter] = useState<string>("");
  const [adminSnap, setAdminSnap] = useState<AdminSnapshot | null>(null);
  const [sandboxInfo, setSandboxInfo] = useState<SandboxInfo | null>(null);
  const [extrasSnap, setExtrasSnap] = useState<ExtrasSnapshot | null>(null);
  const [quarantineInputPath, setQuarantineInputPath] = useState<string>("");
  const [netAppPath, setNetAppPath] = useState<string>("");
  const [netMedium, setNetMedium] = useState<string>("all");
  const [netDurationSecs, setNetDurationSecs] = useState<string>("");
  const [netRules, setNetRules] = useState<NetworkRuleRecord[]>([]);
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
  const [scanningProgramPath, setScanningProgramPath] = useState<string | null>(null);
  const [batchProgress, setBatchProgress] = useState<BatchProgressState | null>(null);
  const batchCancelRef = useRef<boolean>(false);
  const [sandboxApps, setSandboxApps] = useState<SandboxAppRule[]>([]);
  const [vtApiKey, setVtApiKey] = useState<string>("");
  const [vtReview, setVtReview] = useState<VirusTotalReview | null>(null);
  const [vtChecking, setVtChecking] = useState<boolean>(false);
  const [lastScannedUrl, setLastScannedUrl] = useState<string | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<{ label: string; run: () => Promise<void> } | null>(null);
  const [detailsOpen, setDetailsOpen] = useState<boolean>(true);
  const [downloadsModalOpen, setDownloadsModalOpen] = useState<boolean>(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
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

  const refreshProcesses = useCallback(async (): Promise<void> => {
    if (bridge.mode !== "desktop") {
      return;
    }
    const res = await bridge.listProcesses();
    setProcesses(res.processes || []);
    setGroups(res.groups || []);
    setProcessTree(res.tree || []);
  }, [bridge]);

  const refreshNetworkRules = useCallback(async (): Promise<void> => {
    if (bridge.mode !== "desktop") {
      return;
    }
    try {
      const rules = await bridge.listNetworkRules();
      setNetRules(Array.isArray(rules) ? rules : []);
    } catch {
      // Ignore optional rule query failure
    }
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
      bridge
        .listInstalledApps()
        .then((apps) => {
          if (mounted) {
            setInstalledApps(Array.isArray(apps) ? apps : []);
          }
        })
        .catch(() => {
          // Ignore optional discovery error
        });
    }
    return () => {
      mounted = false;
    };
  }, [bridge]);

  useEffect(() => {
    if (bridge.mode !== "desktop") {
      return;
    }
    if (activeTab === "network") {
      void refreshNetworkRules();
    } else if (activeTab === "processes") {
      void refreshProcesses().catch((err: unknown) =>
        setErrorText(err instanceof Error ? err.message : String(err)),
      );
    } else if (activeTab === "admin") {
      bridge
        .getAdminSnapshot()
        .then(setAdminSnap)
        .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
    } else if (activeTab === "sandbox") {
      bridge
        .getSandboxInfo()
        .then(setSandboxInfo)
        .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
      void refreshInstalledApps();
      bridge
        .listSandboxApps()
        .then((rules) => setSandboxApps(Array.isArray(rules) ? rules : []))
        .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
    } else if (activeTab === "extras") {
      bridge
        .getExtrasSnapshot()
        .then(setExtrasSnap)
        .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
    }
  }, [bridge, activeTab, refreshInstalledApps, refreshNetworkRules, refreshProcesses]);

  const handleScanSingleFile = useCallback(
    async (file: File): Promise<void> => {
      setScanning(true);
      setErrorText(null);
      setVtReview(null);
      setLastScannedUrl(null);
      setLastScannedDiskPath(null);
      try {
        const buffer = new Uint8Array(await file.arrayBuffer());
        const result = await bridge.scanBytes(file.name, buffer);
        setReport(result);
        setDetailsOpen(true);
        triggerPulse();
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        setScanning(false);
      }
    },
    [bridge, triggerPulse],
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
        setDetailsOpen(true);
        triggerPulse();
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        setScanning(false);
      }
    },
    [bridge, triggerPulse],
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
        setDetailsOpen(true);
        triggerPulse();
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        setScanning(false);
      }
    },
    [bridge, triggerPulse],
  );

  const handleScanRepoUrl = async (ev: React.FormEvent<HTMLFormElement>): Promise<void> => {
    ev.preventDefault();
    setScanning(true);
    setErrorText(null);
    setVtReview(null);
    setLastScannedDiskPath(null);
    try {
      const cleanedUrl = repoUrl.trim();
      setLastScannedUrl(cleanedUrl);
      const fetched = await fetchPublicGitHubRepo(cleanedUrl, (msg) => setStatusNote(msg));
      const result = await bridge.scanTree(fetched.rootName, fetched.entries);
      if (fetched.truncatedNote && !result.truncated_reason) {
        result.truncated_reason = fetched.truncatedNote;
      }
      setReport(result);
      setDetailsOpen(true);
      setStatusNote(null);
      triggerPulse();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  };

  const handleScanOneProgram = useCallback(
    async (app: InstalledAppCandidate): Promise<void> => {
      setScanningProgramPath(app.executable_path);
      setErrorText(null);
      try {
        const res = await bridge.scanPath(app.executable_path);
        setProgramResults((prev) => ({
          ...prev,
          [app.executable_path]: res,
        }));
        triggerPulse();
      } catch (err) {
        setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        setScanningProgramPath(null);
      }
    },
    [bridge, triggerPulse],
  );

  const handleScanProgramBatch = useCallback(
    async (apps: InstalledAppCandidate[]): Promise<void> => {
      if (apps.length === 0) {
        return;
      }
      batchCancelRef.current = false;
      setErrorText(null);
      setBatchProgress({
        done: 0,
        total: apps.length,
        active: true,
        currentName: apps[0].name,
      });

      let completed = 0;
      for (const app of apps) {
        if (batchCancelRef.current) {
          break;
        }
        setScanningProgramPath(app.executable_path);
        setBatchProgress({
          done: completed,
          total: apps.length,
          active: true,
          currentName: app.name,
        });
        try {
          const res = await bridge.scanPath(app.executable_path);
          setProgramResults((prev) => ({
            ...prev,
            [app.executable_path]: res,
          }));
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
          setProgramResults((prev) => ({
            ...prev,
            [app.executable_path]: fallbackReport,
          }));
        }
        completed += 1;
      }

      setScanningProgramPath(null);
      setBatchProgress({
        done: completed,
        total: apps.length,
        active: false,
        currentName: "",
      });
      triggerPulse();
    },
    [bridge, triggerPulse],
  );

  const handleCheckVirusTotal = async (): Promise<void> => {
    if (!report) {
      return;
    }
    setVtChecking(true);
    setErrorText(null);
    try {
      const res = await bridge.checkVirusTotal(report.sha256, vtApiKey);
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
      setStatusNote("Saved optional VirusTotal API key locally.");
      triggerPulse();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleBrowseSandboxExe = async (): Promise<void> => {
    setErrorText(null);
    try {
      const picked = await bridge.pickExecutable();
      if (picked) {
        setSandboxExe(picked);
        const parts = picked.split(/[/\\]/);
        const stem = (parts[parts.length - 1] || "App").replace(/\.[^.]+$/, "");
        if (!sandboxAppName.trim()) {
          setSandboxAppName(stem);
        }
      }
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSaveAlwaysSandboxRule = async (): Promise<void> => {
    if (!sandboxExe.trim()) {
      return;
    }
    setErrorText(null);
    try {
      const id = `app-${Date.now()}`;
      const res = await bridge.saveSandboxApp({
        id,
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
      const updated = await bridge.listSandboxApps();
      setSandboxApps(updated);
      triggerPulse();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDrop = async (ev: React.DragEvent<HTMLLabelElement>): Promise<void> => {
    ev.preventDefault();
    setDragging(false);
    try {
      const parsed = await readDroppedEntries(ev.dataTransfer.items);
      if (parsed.singleFile) {
        await handleScanSingleFile(parsed.singleFile);
      } else if (parsed.folderFiles.length > 0 && parsed.folderName) {
        await handleScanFolderFiles(parsed.folderName, parsed.folderFiles);
      }
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleNetApply = async (ev: React.FormEvent<HTMLFormElement>): Promise<void> => {
    ev.preventDefault();
    setErrorText(null);
    try {
      const secs = netDurationSecs ? Number(netDurationSecs) : null;
      const msg = await bridge.applyNetworkBlock(`rule-${Date.now()}`, netAppPath, netMedium, secs);
      setStatusNote(msg);
      await refreshNetworkRules();
      triggerPulse();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSandboxLaunch = async (ev: React.FormEvent<HTMLFormElement>): Promise<void> => {
    ev.preventDefault();
    setErrorText(null);
    try {
      const pid = await bridge.launchSandboxed(sandboxExe, sandboxPreset, sandboxAllowNet);
      setStatusNote(`Launched sandboxed PID ${pid}`);
      triggerPulse();
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const confirmProcessAction = async (
    action: "freeze" | "stop",
    pids: number[],
    label: string,
  ): Promise<void> => {
    try {
      const preview = await bridge.previewGroupAction(action, pids);
      const skippedText =
        preview.skipped_critical_pids.length > 0
          ? ` (${preview.skipped_critical_pids.length} critical OS PID(s) automatically protected)`
          : "";
      setPendingConfirm({
        label: `${action === "freeze" ? "Freeze" : "Stop"} ${preview.target_pids.length} non-critical process(es) in ${label}?${skippedText}`,
        run: async (): Promise<void> => {
          const count = await bridge.mutateGroup(action, preview.target_pids);
          setStatusNote(`${action === "freeze" ? "Frozen" : "Stopped"} ${count} process(es).`);
          await refreshProcesses();
        },
      });
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const sortedReportFindings = useMemo(() => {
    if (!report) {
      return [];
    }
    return [...report.findings].sort(
      (a, b) => (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99),
    );
  }, [report]);

  const filteredGroups = useMemo(() => {
    const q = procFilter.trim().toLowerCase();
    if (!q) {
      return groups;
    }
    return groups.filter((g) => g.label.toLowerCase().includes(q) || g.match_basis.toLowerCase().includes(q));
  }, [groups, procFilter]);

  return (
    <div className="vg-shell">
      <header className="vg-header">
        <div>
          <h1 className="vg-title">{UI_STRINGS.appName}</h1>
          <p className="vg-subtitle ui-selectable-text">
            {bridge.mode === "browser" ? UI_STRINGS.subtitleBrowser : UI_STRINGS.subtitleDesktop}
          </p>
        </div>
        <div className="vg-toolbar">
          <button
            type="button"
            data-testid="theme.toggle"
            data-frequency="frequent"
            aria-label={UI_STRINGS.themeToggleAria}
            title={UI_STRINGS.tooltips.themeToggle}
            onClick={(): void => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
          >
            <IconCrossfade
              active={theme === "dark"}
              whenActive={<SunSvg />}
              whenIdle={<MoonSvg />}
              label={UI_STRINGS.themeToggleAria}
            />
            <span>{theme === "dark" ? UI_STRINGS.themeLightLabel : UI_STRINGS.themeDarkLabel}</span>
          </button>
          {bridge.mode === "browser" ? (
            <button
              type="button"
              data-testid="downloads.open"
              data-frequency="occasional"
              title={UI_STRINGS.tooltips.downloadsOpen}
              onClick={(): void => setDownloadsModalOpen(true)}
            >
              {UI_STRINGS.downloadBtnLabel}
            </button>
          ) : (
            <button
              type="button"
              data-testid="header.undo_all"
              data-frequency="occasional"
              title={UI_STRINGS.tooltips.headerUndoAll}
              onClick={(): void => {
                void bridge
                  .undoAll()
                  .then((cleared) => setStatusNote(`Cleared ${cleared} active VibeGuard rule(s).`))
                  .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
              }}
            >
              {UI_STRINGS.desktop.undoAllBtn}
            </button>
          )}
        </div>
      </header>

      <nav className="vg-nav" aria-label="Primary controls">
        <button
          type="button"
          data-testid="nav.check"
          data-frequency="frequent"
          className={activeTab === "check" ? "ui-btn-primary" : undefined}
          aria-pressed={activeTab === "check"}
          title="Scan files, shortcuts, symlinks, local paths, GitHub repos, or installed programs"
          onClick={(): void => setActiveTab("check")}
        >
          {UI_STRINGS.tabs.check}
        </button>
        <button
          type="button"
          data-testid="nav.network"
          data-frequency="frequent"
          className={activeTab === "network" ? "ui-btn-primary" : undefined}
          aria-pressed={activeTab === "network"}
          title="Block per-app network traffic with timers or enable panic lockdown"
          onClick={(): void => setActiveTab("network")}
        >
          {UI_STRINGS.tabs.network}
        </button>
        <button
          type="button"
          data-testid="nav.processes"
          data-frequency="frequent"
          className={activeTab === "processes" ? "ui-btn-primary" : undefined}
          aria-pressed={activeTab === "processes"}
          title="Inspect running process groups and parent/child process hierarchy"
          onClick={(): void => setActiveTab("processes")}
        >
          {UI_STRINGS.tabs.processes}
        </button>
        <button
          type="button"
          data-testid="nav.admin"
          data-frequency="frequent"
          className={activeTab === "admin" ? "ui-btn-primary" : undefined}
          aria-pressed={activeTab === "admin"}
          title="Inspect elevated processes and automatic startup items"
          onClick={(): void => setActiveTab("admin")}
        >
          {UI_STRINGS.tabs.admin}
        </button>
        <button
          type="button"
          data-testid="nav.sandbox"
          data-frequency="frequent"
          className={activeTab === "sandbox" ? "ui-btn-primary" : undefined}
          aria-pressed={activeTab === "sandbox"}
          title="Launch programs inside strict sandboxes or create always-sandbox wrappers"
          onClick={(): void => setActiveTab("sandbox")}
        >
          {UI_STRINGS.tabs.sandbox}
        </button>
        <button
          type="button"
          data-testid="nav.extras"
          data-frequency="frequent"
          className={activeTab === "extras" ? "ui-btn-primary" : undefined}
          aria-pressed={activeTab === "extras"}
          title="Watch Downloads folder and manage encrypted Quarantine Vault items"
          onClick={(): void => setActiveTab("extras")}
        >
          {UI_STRINGS.tabs.extras}
        </button>
      </nav>

      {bridge.mode === "browser" && (
        <section className="vg-panel vg-panel-mb" aria-label={UI_STRINGS.browserNoticeTitle}>
          <strong className="vg-block-heading">{UI_STRINGS.browserNoticeTitle}</strong>
          <p className="vg-muted-sm ui-selectable-text">{UI_STRINGS.browserNoticeBody}</p>
        </section>
      )}

      {statusNote && (
        <div role="status" className="vg-panel vg-panel-mb">
          <span className="ui-selectable-text">{statusNote}</span>
        </div>
      )}

      {errorText && (
        <div role="alert" className="vg-panel vg-panel-danger">
          <span className="ui-selectable-text">{errorText}</span>
        </div>
      )}

      {activeTab === "check" && (
        <div className="vg-stack-sm">
          <div className="vg-toolbar" role="tablist" aria-label="Check scan modes">
            <button
              type="button"
              data-testid="check.mode_single"
              role="tab"
              aria-selected={checkMode === "single"}
              className={checkMode === "single" ? "ui-btn-primary" : undefined}
              title={UI_STRINGS.tooltips.checkModeSingle}
              onClick={(): void => setCheckMode("single")}
            >
              {UI_STRINGS.checkModes.single}
            </button>
            <button
              type="button"
              data-testid="check.mode_programs"
              role="tab"
              aria-selected={checkMode === "programs"}
              className={checkMode === "programs" ? "ui-btn-primary" : undefined}
              title={UI_STRINGS.tooltips.checkModePrograms}
              onClick={(): void => {
                setCheckMode("programs");
                if (bridge.mode === "desktop" && installedApps.length === 0) {
                  void refreshInstalledApps();
                }
              }}
            >
              {bridge.mode === "desktop"
                ? `${UI_STRINGS.checkModes.programs} (${installedApps.length})`
                : UI_STRINGS.checkModes.programs}
            </button>
          </div>

          {checkMode === "programs" ? (
            bridge.mode === "browser" ? (
              <section className="vg-panel vg-stack-sm" aria-label={UI_STRINGS.impossibleTitle}>
                <h2 className="vg-title-md">{UI_STRINGS.impossibleTitle}</h2>
                <p className="ui-selectable-text">{UI_STRINGS.impossibleBody}</p>
                <div>
                  <button
                    type="button"
                    data-testid="programs.open_downloads"
                    className="ui-btn-primary"
                    title={UI_STRINGS.tooltips.downloadsOpen}
                    onClick={(): void => setDownloadsModalOpen(true)}
                  >
                    {UI_STRINGS.downloadBtnLabel}
                  </button>
                </div>
              </section>
            ) : (
              <InstalledProgramsPanel
                installedApps={installedApps}
                resultsByPath={programResults}
                scanningPath={scanningProgramPath}
                batchProgress={batchProgress}
                onRefresh={(): void => {
                  void refreshInstalledApps();
                }}
                onScanOne={handleScanOneProgram}
                onScanBatch={handleScanProgramBatch}
                onCancelBatch={(): void => {
                  batchCancelRef.current = true;
                }}
                onOpenDossier={(selectedReport, exePath): void => {
                  setReport(selectedReport);
                  setLastScannedDiskPath(exePath);
                  setManualPath(exePath);
                  setCheckMode("single");
                  setDetailsOpen(true);
                }}
                onRunSandbox={(exePath, appName): void => {
                  setSandboxExe(exePath);
                  setSandboxAppName(appName);
                  setActiveTab("sandbox");
                }}
                onBlockNetwork={(exePath): void => {
                  setNetAppPath(exePath);
                  setActiveTab("network");
                }}
              />
            )
          ) : (
            <div className="vg-split">
              <section className="vg-panel vg-stack-sm" aria-label="Input scanner">
                <div className="vg-guide-banner ui-selectable-text">{UI_STRINGS.pageGuides.checkSingle}</div>

                <label
                  className="ui-file-dropzone"
                  data-dragging={dragging ? "true" : "false"}
                  data-testid="scan.dropzone"
                  onDragOver={(ev: React.DragEvent<HTMLLabelElement>): void => {
                    ev.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={(): void => setDragging(false)}
                  onDrop={handleDrop}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    className="ui-file-input"
                    data-testid="scan.file_input"
                    aria-label={UI_STRINGS.dropzoneTitle}
                    onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => {
                      const picked = ev.target.files?.[0];
                      if (picked) {
                        void handleScanSingleFile(picked);
                      }
                    }}
                  />
                  <strong>{scanning ? UI_STRINGS.scanningLabel : UI_STRINGS.dropzoneTitle}</strong>
                  <span className="vg-muted-xs ui-selectable-text">{UI_STRINGS.dropzoneHint}</span>
                </label>

                <div className="vg-toolbar">
                  <button
                    type="button"
                    data-testid="scan.browse_file_btn"
                    data-frequency="occasional"
                    title={UI_STRINGS.tooltips.browseFile}
                    onClick={(): void => fileInputRef.current?.click()}
                  >
                    {UI_STRINGS.browseFileLabel}
                  </button>
                  <button
                    type="button"
                    data-testid="scan.folder_btn"
                    data-frequency="occasional"
                    title={UI_STRINGS.tooltips.browseFolder}
                    onClick={(): void => folderInputRef.current?.click()}
                  >
                    {UI_STRINGS.folderPickerLabel}
                  </button>
                  <input
                    ref={folderInputRef}
                    type="file"
                    className="ui-file-input"
                    data-testid="scan.folder_input"
                    aria-label={UI_STRINGS.folderPickerLabel}
                    // eslint-disable-next-line @typescript-eslint/ban-ts-comment
                    // @ts-ignore webkitdirectory is supported in Chromium/Firefox/Safari
                    webkitdirectory=""
                    multiple
                    onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => {
                      const files = Array.from(ev.target.files || []);
                      if (files.length > 0) {
                        const root = files[0].webkitRelativePath.split("/")[0] || "selected-folder";
                        void handleScanFolderFiles(root, files);
                      }
                    }}
                  />
                </div>

                <form
                  onSubmit={(ev: React.FormEvent<HTMLFormElement>): void => {
                    ev.preventDefault();
                    void handleScanPath(manualPath);
                  }}
                  className="vg-row-divider vg-stack-sm"
                >
                  <label htmlFor="scan.path_input" className="vg-label-full">
                    {UI_STRINGS.manualPathLabel}
                  </label>
                  {bridge.mode === "browser" ? (
                    <span className="vg-muted-xs ui-selectable-text">{UI_STRINGS.manualPathBrowserNote}</span>
                  ) : null}
                  <div className="vg-toolbar">
                    <input
                      id="scan.path_input"
                      data-testid="scan.path_input"
                      type="text"
                      disabled={bridge.mode === "browser"}
                      value={manualPath}
                      placeholder={UI_STRINGS.manualPathPlaceholder}
                      title={
                        bridge.mode === "browser"
                          ? UI_STRINGS.manualPathBrowserNote
                          : UI_STRINGS.manualPathLabel
                      }
                      onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                        setManualPath(ev.target.value)
                      }
                      className="vg-input-grow"
                    />
                    {bridge.mode === "desktop" && (
                      <>
                        <button
                          type="button"
                          data-testid="scan.path_browse"
                          title={UI_STRINGS.tooltips.browsePath}
                          onClick={(): void => {
                            void bridge
                              .pickScanTarget()
                              .then((picked) => {
                                if (picked) {
                                  setManualPath(picked);
                                }
                              })
                              .catch((err: unknown) =>
                                setErrorText(err instanceof Error ? err.message : String(err)),
                              );
                          }}
                        >
                          {UI_STRINGS.browsePathBtn}
                        </button>
                        <button
                          type="submit"
                          data-testid="scan.path_submit"
                          className="ui-btn-primary"
                          disabled={scanning || !manualPath.trim()}
                          title={UI_STRINGS.tooltips.scanPath}
                        >
                          {UI_STRINGS.scanPathBtn}
                        </button>
                      </>
                    )}
                  </div>
                </form>

                <form onSubmit={handleScanRepoUrl} className="vg-row-divider vg-toolbar">
                  <label htmlFor="scan.repo_input" className="vg-label-full">
                    {UI_STRINGS.repoInputLabel}
                  </label>
                  <input
                    id="scan.repo_input"
                    data-testid="scan.repo_input"
                    type="url"
                    value={repoUrl}
                    placeholder={UI_STRINGS.repoInputPlaceholder}
                    onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setRepoUrl(ev.target.value)}
                    className="vg-input-grow"
                  />
                  <button
                    type="submit"
                    data-testid="scan.repo_submit"
                    className="ui-btn-primary"
                    disabled={scanning || !repoUrl.trim()}
                    title={UI_STRINGS.tooltips.repoScan}
                  >
                    {UI_STRINGS.repoScanBtn}
                  </button>
                </form>

                <div className="vg-row-divider">
                  <MoreOptionsMenu
                    label={UI_STRINGS.moreOptionsLabel}
                    tooltip={UI_STRINGS.tooltips.moreToggle}
                  >
                    <div className="vg-stack-sm">
                      {capabilities.map((cap) => (
                        <div key={cap.feature} className="vg-row-divider">
                          <div className="vg-flex-between">
                            <strong>{cap.feature}</strong>
                            <span className="vg-badge" data-tone={cap.level === "full" ? "clean" : "partial"}>
                              {cap.level}
                            </span>
                          </div>
                          <div className="vg-muted-xs ui-selectable-text">{cap.reason}</div>
                        </div>
                      ))}
                    </div>
                  </MoreOptionsMenu>
                </div>
              </section>

              <section className="vg-panel" aria-label="Inspection dossier">
                {!report ? (
                  <p className="vg-muted-sm ui-selectable-text">
                    Select a file, package, archive, shortcut, folder, local path, or public GitHub URL to inspect content without executing it.
                  </p>
                ) : (
                  <RubberBandScroll>
                    <div {...pulseProps} className={`${pulseProps.className} vg-flex-between`}>
                      <div>
                        <h2 className="vg-title-md">{report.target_name}</h2>
                        <div className="vg-mono vg-muted-sm">
                          {report.detected_type} | {report.size_bytes} bytes | entropy {report.entropy.toFixed(2)}
                        </div>
                      </div>
                      <span className="vg-badge" data-testid="report.verdict" data-tone={verdictTone(report.verdict)}>
                        {UI_STRINGS.verdicts[report.verdict]}
                      </span>
                    </div>

                    {report.origin_hint && (
                      <div className="vg-mono vg-muted-xs ui-selectable-text vg-mt-sm">
                        Origin / Resolved path: {report.origin_hint}
                      </div>
                    )}

                    <ul className="vg-list-reasons">
                      {report.reasons.map((reason) => (
                        <li key={reason} className="ui-selectable-text">
                          {reason}
                        </li>
                      ))}
                    </ul>

                    {report.build_files_detected.length > 0 && (
                      <div className="vg-panel vg-panel-warn">
                        <strong>Build scripts detected</strong>
                        <p className="vg-muted-sm ui-selectable-text">
                          Found {report.build_files_detected.join(", ")}. Run builds inside an isolated sandbox only.
                        </p>
                      </div>
                    )}

                    <div className="vg-toolbar vg-mt-sm">
                      <button
                        type="button"
                        data-testid="report.toggle_details"
                        data-frequency="frequent"
                        title={UI_STRINGS.tooltips.toggleDetails}
                        onClick={(): void => setDetailsOpen((prev) => !prev)}
                      >
                        {detailsOpen ? "Hide details" : "Show details"}
                      </button>
                      <button
                        type="button"
                        data-testid="report.export_json"
                        title={UI_STRINGS.tooltips.exportJson}
                        onClick={(): void => exportScanReportJson(report)}
                      >
                        {UI_STRINGS.exportJsonLabel}
                      </button>
                      <button
                        type="button"
                        data-testid="report.export_md"
                        title={UI_STRINGS.tooltips.exportMd}
                        onClick={(): void => exportScanReportMarkdown(report)}
                      >
                        {UI_STRINGS.exportMdLabel}
                      </button>
                      {bridge.mode === "desktop" && lastScannedDiskPath && (
                        <>
                          <button
                            type="button"
                            data-testid="report.sandbox_btn"
                            title={UI_STRINGS.tooltips.quickSandbox}
                            onClick={(): void => {
                              setSandboxExe(lastScannedDiskPath);
                              setSandboxAppName(report.target_name);
                              setActiveTab("sandbox");
                            }}
                          >
                            Run in Sandbox
                          </button>
                          <button
                            type="button"
                            data-testid="report.block_net_btn"
                            title={UI_STRINGS.tooltips.quickBlockNet}
                            onClick={(): void => {
                              setNetAppPath(lastScannedDiskPath);
                              setActiveTab("network");
                            }}
                          >
                            Block Network
                          </button>
                          <button
                            type="button"
                            data-testid="report.quarantine_btn"
                            className="ui-btn-danger"
                            title={UI_STRINGS.tooltips.quickQuarantine}
                            onClick={(): void =>
                              setPendingConfirm({
                                label: `Move ${lastScannedDiskPath} into non-executable quarantine vault?`,
                                run: async (): Promise<void> => {
                                  const rec = await bridge.quarantineFile(
                                    lastScannedDiskPath,
                                    report.reasons[0] || "Manual quarantine",
                                  );
                                  setStatusNote(`Quarantined to ${rec.vault_path}`);
                                },
                              })
                            }
                          >
                            Quarantine file
                          </button>
                        </>
                      )}
                    </div>

                    <ExpandMorph open={detailsOpen}>
                      <div className="vg-stack-sm vg-mt-sm">
                        <div className="vg-mono ui-selectable-text">SHA-256: {report.sha256}</div>
                        <div className="vg-mono ui-selectable-text">BLAKE3: {report.blake3}</div>

                        <div className="vg-row-divider vg-stack-sm" data-testid="virustotal.section">
                          <strong>{UI_STRINGS.virustotal.heading}</strong>
                          <p className="vg-muted-xs ui-selectable-text">
                            {report.detected_type === "source_repo" && lastScannedUrl
                              ? UI_STRINGS.virustotal.repoInstructions
                              : UI_STRINGS.virustotal.fileInstructions}
                          </p>
                          <div className="vg-toolbar">
                            <a
                              data-testid="virustotal.report_link"
                              href={
                                report.detected_type === "source_repo" && lastScannedUrl
                                  ? buildVirusTotalSearchUrl(lastScannedUrl)
                                  : buildVirusTotalFileUrl(report.sha256)
                              }
                              target="_blank"
                              rel="noreferrer"
                              title={UI_STRINGS.tooltips.vtOpenReport}
                              className="ui-btn"
                            >
                              {report.detected_type === "source_repo" && lastScannedUrl
                                ? UI_STRINGS.virustotal.openSearchBtn
                                : UI_STRINGS.virustotal.openReportBtn}
                            </a>
                            {report.detected_type !== "source_repo" && report.sha256 && (
                              <button
                                type="button"
                                data-testid="virustotal.check_btn"
                                disabled={vtChecking}
                                title={UI_STRINGS.tooltips.vtCheckHash}
                                onClick={(): void => {
                                  void handleCheckVirusTotal();
                                }}
                              >
                                {vtChecking
                                  ? UI_STRINGS.virustotal.checkingLabel
                                  : UI_STRINGS.virustotal.checkHashBtn}
                              </button>
                            )}
                          </div>

                          {vtReview && (
                            <div className="vg-panel" data-testid="virustotal.result">
                              <div className="vg-muted-sm ui-selectable-text">
                                <strong>{vtReview.summary}</strong>
                              </div>
                              {vtReview.flagged_vendors.length > 0 && (
                                <div className="vg-muted-xs ui-selectable-text">
                                  Flagged by: {vtReview.flagged_vendors.join(", ")}
                                </div>
                              )}
                              <div className="vg-muted-xs ui-selectable-text">{vtReview.instructions}</div>
                              {vtReview.status === "not_found" && (
                                <div className="vg-mt-sm">
                                  <a
                                    data-testid="virustotal.upload_btn"
                                    href={vtReview.upload_url}
                                    target="_blank"
                                    rel="noreferrer"
                                    title={UI_STRINGS.tooltips.vtUploadOpen}
                                    className="ui-btn"
                                  >
                                    {UI_STRINGS.virustotal.uploadBtn}
                                  </a>
                                </div>
                              )}
                            </div>
                          )}

                          <MoreOptionsMenu
                            label={UI_STRINGS.virustotal.keyLabel}
                            tooltip="Show or hide optional VirusTotal API v3 key settings"
                          >
                            <div className="vg-toolbar">
                              <input
                                id="vt.api_key_input"
                                data-testid="vt.api_key_input"
                                type="password"
                                aria-label={UI_STRINGS.virustotal.keyLabel}
                                placeholder={UI_STRINGS.virustotal.keyPlaceholder}
                                value={vtApiKey}
                                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                                  setVtApiKey(ev.target.value)
                                }
                                className="vg-input-grow"
                              />
                              <button
                                type="button"
                                data-testid="vt.save_key_btn"
                                title={UI_STRINGS.tooltips.vtSaveKey}
                                onClick={(): void => {
                                  void handleSaveVtApiKey();
                                }}
                              >
                                {UI_STRINGS.virustotal.saveKeyBtn}
                              </button>
                            </div>
                          </MoreOptionsMenu>
                        </div>

                        {report.android_info && (
                          <div className="vg-row-divider">
                            <strong>Android Package Audit</strong>
                            <div className="vg-muted-sm ui-selectable-text">
                              Package: {report.android_info.package_name || "unknown"} | High-risk permissions:{" "}
                              {report.android_info.high_risk_permissions.join(", ") || "none"} | Trackers:{" "}
                              {report.android_info.trackers_detected.join(", ") || "none"} | Dynamic loading:{" "}
                              {report.android_info.dynamic_code_loading.join(", ") || "none"}
                            </div>
                          </div>
                        )}
                        {sortedReportFindings.map((finding, idx) => (
                          <div key={`${finding.id}-${idx}`} className="vg-row-divider">
                            <strong>
                              [{finding.severity}] {finding.title}
                            </strong>
                            <div className="vg-muted-sm ui-selectable-text">
                              {finding.detail} ({finding.path})
                            </div>
                          </div>
                        ))}
                      </div>
                    </ExpandMorph>
                  </RubberBandScroll>
                )}
              </section>
            </div>
          )}
        </div>
      )}

      {activeTab !== "check" && (
        <section className="vg-panel" aria-label={activeTab}>
          {bridge.mode === "browser" ? (
            <div className="vg-stack-sm">
              <h2 className="vg-title-md">{UI_STRINGS.impossibleTitle}</h2>
              <p className="ui-selectable-text">{UI_STRINGS.impossibleBody}</p>
              <div>
                <button
                  type="button"
                  data-testid="browser.open_downloads"
                  className="ui-btn-primary"
                  title={UI_STRINGS.tooltips.downloadsOpen}
                  onClick={(): void => setDownloadsModalOpen(true)}
                >
                  {UI_STRINGS.downloadBtnLabel}
                </button>
              </div>
            </div>
          ) : (
            <div className="vg-stack-sm">
              <h2 className="vg-title-md">{UI_STRINGS.tabs[activeTab]}</h2>

              {activeTab === "network" && (
                <div className="vg-stack-sm">
                  <div className="vg-guide-banner ui-selectable-text">{UI_STRINGS.pageGuides.network}</div>
                  <form onSubmit={handleNetApply} className="vg-toolbar">
                    <input
                      id="net.app_input"
                      data-testid="net.app_input"
                      aria-label={UI_STRINGS.desktop.netAppLabel}
                      placeholder={UI_STRINGS.desktop.netAppPlaceholder}
                      value={netAppPath}
                      onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setNetAppPath(ev.target.value)}
                      className="vg-input-grow"
                    />
                    <button
                      type="button"
                      data-testid="net.browse_btn"
                      title={UI_STRINGS.tooltips.netBrowse}
                      onClick={(): void => {
                        void bridge
                          .pickExecutable()
                          .then((picked) => {
                            if (picked) {
                              setNetAppPath(picked);
                            }
                          })
                          .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
                      }}
                    >
                      {UI_STRINGS.desktop.sandboxBrowseBtn}
                    </button>
                    <select
                      id="net.medium_select"
                      data-testid="net.medium_select"
                      aria-label={UI_STRINGS.desktop.netMediumLabel}
                      value={netMedium}
                      onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => setNetMedium(ev.target.value)}
                    >
                      <option value="all">All adapters</option>
                      <option value="wifi">Wi-Fi</option>
                      <option value="wired">Wired</option>
                      <option value="mobile_data">Mobile data</option>
                    </select>
                    <select
                      id="net.duration_select"
                      data-testid="net.duration_select"
                      aria-label={UI_STRINGS.desktop.netDurationLabel}
                      value={netDurationSecs}
                      onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => setNetDurationSecs(ev.target.value)}
                    >
                      <option value="">Until unblocked</option>
                      <option value="600">10 minutes</option>
                      <option value="3600">1 hour</option>
                      <option value="14400">4 hours</option>
                    </select>
                    <button
                      type="submit"
                      data-testid="net.apply_block"
                      className="ui-btn-primary"
                      disabled={!netAppPath.trim()}
                      title={UI_STRINGS.tooltips.netApplyBlock}
                    >
                      {UI_STRINGS.desktop.netApplyBtn}
                    </button>
                  </form>
                  <div className="vg-toolbar">
                    <button
                      type="button"
                      data-testid="net.panic_btn"
                      className="ui-btn-danger"
                      title={UI_STRINGS.tooltips.netPanic}
                      onClick={(): void =>
                        setPendingConfirm({
                          label: "Block all non-essential outbound traffic now?",
                          run: async (): Promise<void> => {
                            const msg = await bridge.setPanicLockdown(true);
                            setStatusNote(msg);
                          },
                        })
                      }
                    >
                      {UI_STRINGS.desktop.panicEnableBtn}
                    </button>
                    <button
                      type="button"
                      data-testid="net.undo_all"
                      title={UI_STRINGS.tooltips.netUndoAll}
                      onClick={(): void => {
                        void bridge
                          .undoAll()
                          .then(async (cleared) => {
                            setStatusNote(`Cleared ${cleared} active rule(s).`);
                            await refreshNetworkRules();
                          });
                      }}
                    >
                      {UI_STRINGS.desktop.undoAllBtn}
                    </button>
                  </div>

                  <div className="vg-row-divider vg-stack-sm">
                    <strong>Active Firewall Block Rules</strong>
                    {netRules.filter((r) => r.active).length === 0 ? (
                      <p className="vg-muted-sm ui-selectable-text">No active per-app firewall blocks.</p>
                    ) : (
                      netRules
                        .filter((r) => r.active)
                        .map((rule) => (
                          <div key={rule.id} className="vg-row-divider vg-flex-between">
                            <div>
                              <div className="vg-mono vg-muted-sm ui-selectable-text">{rule.target}</div>
                              <div className="vg-muted-xs ui-selectable-text">
                                Medium: {rule.medium}
                                {rule.expires_at_unix
                                  ? ` | Expires at ${new Date(rule.expires_at_unix * 1000).toLocaleTimeString()}`
                                  : " | Persistent"}
                              </div>
                            </div>
                            <button
                              type="button"
                              data-testid="net.clear_rule"
                              title={UI_STRINGS.tooltips.netUnblock}
                              onClick={(): void => {
                                void bridge
                                  .clearNetworkBlock(rule.id)
                                  .then(async (msg) => {
                                    setStatusNote(msg);
                                    await refreshNetworkRules();
                                  })
                                  .catch((err: unknown) =>
                                    setErrorText(err instanceof Error ? err.message : String(err)),
                                  );
                              }}
                            >
                              Unblock
                            </button>
                          </div>
                        ))
                    )}
                  </div>
                </div>
              )}

              {activeTab === "processes" && (
                <div className="vg-stack-sm">
                  <div className="vg-guide-banner ui-selectable-text">{UI_STRINGS.pageGuides.processes}</div>
                  <div className="vg-toolbar">
                    <input
                      id="proc.search"
                      data-testid="proc.search"
                      type="search"
                      value={procFilter}
                      aria-label="Filter process groups"
                      placeholder="Filter groups by app, publisher, or folder..."
                      onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setProcFilter(ev.target.value)}
                      className="vg-input-grow"
                    />
                    <button
                      type="button"
                      data-testid="proc.view_toggle"
                      title={UI_STRINGS.tooltips.procViewToggle}
                      onClick={(): void => setProcView((prev) => (prev === "groups" ? "tree" : "groups"))}
                    >
                      {procView === "groups" ? "Show Process Tree" : "Show Process Groups"}
                    </button>
                    <button
                      type="button"
                      data-testid="proc.refresh"
                      title={UI_STRINGS.tooltips.procRefresh}
                      onClick={(): void => {
                        void refreshProcesses().catch((err: unknown) =>
                          setErrorText(err instanceof Error ? err.message : String(err)),
                        );
                      }}
                    >
                      Refresh
                    </button>
                  </div>

                  <p className="vg-muted-sm ui-selectable-text">
                    Loaded {processes.length} processes across {groups.length} groups. Similar-name matches are marked hint only.
                  </p>

                  {procView === "tree" ? (
                    <ProcessTreeView nodes={processTree} />
                  ) : (
                    filteredGroups.slice(0, 20).map((grp) => (
                      <div key={grp.group_id} className="vg-row-divider vg-flex-between">
                        <div>
                          <strong>{grp.label}</strong>{" "}
                          <span className="vg-badge" data-tone={grp.name_hint_only ? "partial" : "clean"}>
                            {grp.name_hint_only ? "Name hint only" : grp.match_basis} ({grp.pids.length})
                          </span>
                        </div>
                        <div className="vg-toolbar">
                          <button
                            type="button"
                            data-testid="proc.freeze_btn"
                            title={UI_STRINGS.tooltips.procFreeze}
                            onClick={(): void => {
                              void confirmProcessAction("freeze", grp.pids, grp.label);
                            }}
                          >
                            {UI_STRINGS.desktop.freezeBtn}
                          </button>
                          <button
                            type="button"
                            data-testid="proc.resume_btn"
                            title={UI_STRINGS.tooltips.procResume}
                            onClick={(): void => {
                              void bridge
                                .mutateGroup("resume", grp.pids)
                                .then((n) => setStatusNote(`Resumed ${n} process(es).`))
                                .catch((err: unknown) =>
                                  setErrorText(err instanceof Error ? err.message : String(err)),
                                );
                            }}
                          >
                            {UI_STRINGS.desktop.resumeBtn}
                          </button>
                          <button
                            type="button"
                            data-testid="proc.stop_btn"
                            className="ui-btn-danger"
                            title={UI_STRINGS.tooltips.procStop}
                            onClick={(): void => {
                              void confirmProcessAction("stop", grp.pids, grp.label);
                            }}
                          >
                            {UI_STRINGS.desktop.stopBtn}
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}

              {activeTab === "admin" && (
                <div className="vg-stack-sm">
                  <div className="vg-guide-banner ui-selectable-text">{UI_STRINGS.pageGuides.admin}</div>
                  <div className="vg-toolbar">
                    <button
                      type="button"
                      data-testid="admin.refresh"
                      title={UI_STRINGS.tooltips.adminRefresh}
                      onClick={(): void => {
                        void bridge
                          .getAdminSnapshot()
                          .then(setAdminSnap)
                          .catch((err: unknown) =>
                            setErrorText(err instanceof Error ? err.message : String(err)),
                          );
                      }}
                    >
                      Refresh admin snapshot
                    </button>
                  </div>
                  <p className="vg-muted-sm ui-selectable-text">
                    {adminSnap?.remediation_note || "Inspecting elevated processes and startup entries..."}
                  </p>

                  <strong>Running Elevated Processes ({adminSnap?.elevated.length ?? 0})</strong>
                  {(adminSnap?.elevated || []).length === 0 ? (
                    <p className="vg-muted-sm ui-selectable-text">No elevated non-kernel processes visible at current token level.</p>
                  ) : (
                    (adminSnap?.elevated || []).slice(0, 15).map((proc) => (
                      <div key={proc.pid} className="vg-row-divider vg-flex-between">
                        <div>
                          <strong>{proc.name}</strong> <span className="vg-mono vg-muted-xs">PID {proc.pid}</span>
                          {proc.exe_path && <div className="vg-mono vg-muted-xs ui-selectable-text">{proc.exe_path}</div>}
                        </div>
                        <div className="vg-toolbar">
                          <button
                            type="button"
                            data-testid="admin.freeze_btn"
                            disabled={proc.is_critical}
                            title={
                              proc.is_critical
                                ? "Protected critical OS process cannot be frozen"
                                : UI_STRINGS.tooltips.adminFreeze
                            }
                            onClick={(): void => {
                              void confirmProcessAction("freeze", [proc.pid], proc.name);
                            }}
                          >
                            Freeze
                          </button>
                          <button
                            type="button"
                            data-testid="admin.stop_btn"
                            className="ui-btn-danger"
                            disabled={proc.is_critical}
                            title={
                              proc.is_critical
                                ? "Protected critical OS process cannot be stopped"
                                : UI_STRINGS.tooltips.adminStop
                            }
                            onClick={(): void => {
                              void confirmProcessAction("stop", [proc.pid], proc.name);
                            }}
                          >
                            Stop
                          </button>
                        </div>
                      </div>
                    ))
                  )}

                  <strong className="vg-mt-sm">Automatic Startup Entries ({adminSnap?.startup.length ?? 0})</strong>
                  {(adminSnap?.startup || []).slice(0, 20).map((entry) => (
                    <div key={`${entry.source}-${entry.name}`} className="vg-row-divider">
                      <strong>{entry.name}</strong> ({entry.source})
                      <div className="vg-mono vg-muted-xs ui-selectable-text">{entry.command}</div>
                    </div>
                  ))}
                </div>
              )}

              {activeTab === "sandbox" && (
                <div className="vg-stack-sm">
                  <div className="vg-guide-banner ui-selectable-text">{UI_STRINGS.pageGuides.sandbox}</div>
                  <div className="vg-muted-sm ui-selectable-text">
                    Isolation strength: <strong>{sandboxInfo?.strength || "checking"}</strong>. VibeGuard wraps selected applications via dedicated launchers and Job Objects and never silently launches them unsandboxed.
                  </div>
                  <form onSubmit={handleSandboxLaunch} className="vg-stack-sm">
                    <div className="vg-toolbar">
                      <input
                        id="sandbox.exe_input"
                        data-testid="sandbox.exe_input"
                        aria-label={UI_STRINGS.desktop.sandboxExeLabel}
                        placeholder={UI_STRINGS.desktop.sandboxExeLabel}
                        value={sandboxExe}
                        onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setSandboxExe(ev.target.value)}
                        className="vg-input-grow"
                      />
                      <button
                        type="button"
                        data-testid="sandbox.browse_btn"
                        title={UI_STRINGS.tooltips.sandboxBrowse}
                        onClick={(): void => {
                          void handleBrowseSandboxExe();
                        }}
                      >
                        {UI_STRINGS.desktop.sandboxBrowseBtn}
                      </button>
                      <button
                        type="submit"
                        data-testid="sandbox.launch_btn"
                        className="ui-btn-primary"
                        disabled={!sandboxExe.trim()}
                        title={UI_STRINGS.tooltips.sandboxLaunch}
                      >
                        {UI_STRINGS.desktop.sandboxLaunchBtn}
                      </button>
                    </div>

                    {installedApps.length > 0 && (
                      <div className="vg-toolbar">
                        <select
                          id="sandbox.installed_select"
                          data-testid="sandbox.installed_select"
                          aria-label={UI_STRINGS.desktop.sandboxInstalledLabel}
                          value=""
                          onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => {
                            const chosen = installedApps.find((a) => a.executable_path === ev.target.value);
                            if (chosen) {
                              setSandboxExe(chosen.executable_path);
                              setSandboxAppName(chosen.name);
                            }
                          }}
                          className="vg-input-grow"
                        >
                          <option value="">{UI_STRINGS.desktop.sandboxInstalledLabel}</option>
                          {installedApps.map((app) => (
                            <option key={app.executable_path} value={app.executable_path}>
                              {app.name} ({app.executable_path})
                            </option>
                          ))}
                        </select>
                      </div>
                    )}

                    <div className="vg-toolbar">
                      <input
                        id="sandbox.app_name"
                        data-testid="sandbox.app_name"
                        aria-label={UI_STRINGS.desktop.sandboxAppNameLabel}
                        placeholder={UI_STRINGS.desktop.sandboxAppNameLabel}
                        value={sandboxAppName}
                        onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setSandboxAppName(ev.target.value)}
                      />
                      <select
                        id="sandbox.preset_select"
                        data-testid="sandbox.preset_select"
                        aria-label={UI_STRINGS.desktop.sandboxPresetLabel}
                        value={sandboxPreset}
                        onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => {
                          const next = ev.target.value;
                          setSandboxPreset(next);
                          setSandboxAllowNet(next === "browser_document");
                          setSandboxAllowChild(next !== "strict_offline");
                        }}
                      >
                        <option value="strict_offline">Strict Offline</option>
                        <option value="build_repo">Build Repo</option>
                        <option value="browser_document">Browser / Document</option>
                      </select>
                      <WheelSafeNumberInput
                        id="sandbox.time_limit"
                        ariaLabel="Sandbox time limit seconds"
                        value={sandboxTimeLimitSecs}
                        min={10}
                        max={86400}
                        step={30}
                        onChange={setSandboxTimeLimitSecs}
                      />
                      <WheelSafeNumberInput
                        id="sandbox.memory_limit"
                        ariaLabel="Sandbox memory limit MB"
                        value={sandboxMemoryMb}
                        min={64}
                        max={16384}
                        step={64}
                        onChange={setSandboxMemoryMb}
                      />
                    </div>

                    <div className="vg-toolbar">
                      <label className="vg-toolbar">
                        <input
                          id="sandbox.allow_net"
                          data-testid="sandbox.allow_net"
                          type="checkbox"
                          checked={sandboxAllowNet}
                          onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setSandboxAllowNet(ev.target.checked)}
                        />
                        <span>{UI_STRINGS.desktop.sandboxAllowNetLabel}</span>
                      </label>
                      <label className="vg-toolbar">
                        <input
                          id="sandbox.allow_child"
                          data-testid="sandbox.allow_child"
                          type="checkbox"
                          checked={sandboxAllowChild}
                          onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setSandboxAllowChild(ev.target.checked)}
                        />
                        <span>{UI_STRINGS.desktop.sandboxAllowChildLabel}</span>
                      </label>
                      <label className="vg-toolbar">
                        <input
                          id="sandbox.create_shortcut"
                          data-testid="sandbox.create_shortcut"
                          type="checkbox"
                          checked={sandboxCreateShortcut}
                          onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                            setSandboxCreateShortcut(ev.target.checked)
                          }
                        />
                        <span>{UI_STRINGS.desktop.sandboxShortcutLabel}</span>
                      </label>
                      <label className="vg-toolbar">
                        <input
                          id="sandbox.try_ifeo"
                          data-testid="sandbox.try_ifeo"
                          type="checkbox"
                          checked={sandboxTryIfeo}
                          onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setSandboxTryIfeo(ev.target.checked)}
                        />
                        <span>{UI_STRINGS.desktop.sandboxIfeoLabel}</span>
                      </label>
                      <button
                        type="button"
                        data-testid="sandbox.save_rule_btn"
                        className="ui-btn-primary"
                        disabled={!sandboxExe.trim()}
                        title={UI_STRINGS.tooltips.sandboxSaveRule}
                        onClick={(): void => {
                          void handleSaveAlwaysSandboxRule();
                        }}
                      >
                        {UI_STRINGS.desktop.sandboxSaveRuleBtn}
                      </button>
                    </div>
                  </form>

                  <div className="vg-row-divider vg-stack-sm">
                    <strong>{UI_STRINGS.desktop.sandboxSelectTitle}</strong>
                    {sandboxApps.length === 0 ? (
                      <p className="vg-muted-sm ui-selectable-text">{UI_STRINGS.desktop.sandboxAlwaysEmpty}</p>
                    ) : (
                      sandboxApps.map((rule) => (
                        <div key={rule.id} className="vg-row-divider vg-flex-between">
                          <div>
                            <strong>{rule.app_name}</strong>{" "}
                            <span className="vg-badge" data-tone={rule.ifeo_intercept_enabled ? "clean" : "partial"}>
                              {rule.ifeo_intercept_enabled ? "IFEO raw EXE hook active" : "Wrapper shortcut active"}
                            </span>
                            <div className="vg-mono vg-muted-xs ui-selectable-text">
                              Target: {rule.executable_path} | Wrapper: {rule.wrapper_path || "created"}
                            </div>
                          </div>
                          <div className="vg-toolbar">
                            <button
                              type="button"
                              data-testid="sandbox.rule_launch"
                              className="ui-btn-primary"
                              title={UI_STRINGS.tooltips.sandboxRunRule}
                              onClick={(): void => {
                                void bridge
                                  .launchSandboxApp(rule.id)
                                  .then((pid) => setStatusNote(`Launched ${rule.app_name} inside sandbox wrapper (PID ${pid}).`))
                                  .catch((err: unknown) =>
                                    setErrorText(err instanceof Error ? err.message : String(err)),
                                  );
                              }}
                            >
                              {UI_STRINGS.desktop.sandboxLaunchRuleBtn}
                            </button>
                            <button
                              type="button"
                              data-testid="sandbox.rule_remove"
                              className="ui-btn-danger"
                              title={UI_STRINGS.tooltips.sandboxRemoveRule}
                              onClick={(): void => {
                                void bridge
                                  .removeSandboxApp(rule.id)
                                  .then(() => bridge.listSandboxApps())
                                  .then((updated) => {
                                    setSandboxApps(updated);
                                    setStatusNote(`Removed always-sandbox wrapper for ${rule.app_name}.`);
                                  })
                                  .catch((err: unknown) =>
                                    setErrorText(err instanceof Error ? err.message : String(err)),
                                  );
                              }}
                            >
                              {UI_STRINGS.desktop.sandboxRemoveRuleBtn}
                            </button>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}

              {activeTab === "extras" && (
                <div className="vg-stack-sm">
                  <div className="vg-guide-banner ui-selectable-text">{UI_STRINGS.pageGuides.extras}</div>
                  <p className="vg-muted-sm ui-selectable-text">
                    Watched Downloads folder: {extrasSnap?.downloads_dir || "Unavailable"} ({extrasSnap?.downloads_file_count ?? 0} files) | Quarantined items: {extrasSnap?.quarantine.length ?? 0}
                  </p>
                  <div className="vg-toolbar">
                    {extrasSnap?.downloads_dir && (
                      <button
                        type="button"
                        data-testid="extras.scan_downloads"
                        className="ui-btn-primary"
                        title={UI_STRINGS.tooltips.extrasScanDownloads}
                        onClick={(): void => {
                          const dl = extrasSnap.downloads_dir;
                          if (dl) {
                            setActiveTab("check");
                            setCheckMode("single");
                            setManualPath(dl);
                            void handleScanPath(dl);
                          }
                        }}
                      >
                        Scan Downloads folder
                      </button>
                    )}
                    <button
                      type="button"
                      data-testid="extras.refresh"
                      title={UI_STRINGS.tooltips.extrasRefresh}
                      onClick={(): void => {
                        void bridge
                          .getExtrasSnapshot()
                          .then(setExtrasSnap)
                          .catch((err: unknown) =>
                            setErrorText(err instanceof Error ? err.message : String(err)),
                          );
                      }}
                    >
                      Refresh vault
                    </button>
                    <button
                      type="button"
                      data-testid="extras.undo_all"
                      title={UI_STRINGS.tooltips.netUndoAll}
                      onClick={(): void => {
                        void bridge.undoAll().then((cleared) => setStatusNote(`Cleared ${cleared} active rule(s).`));
                      }}
                    >
                      {UI_STRINGS.desktop.undoAllBtn}
                    </button>
                  </div>

                  <div className="vg-row-divider vg-toolbar">
                    <input
                      id="extras.quarantine_input"
                      data-testid="extras.quarantine_input"
                      aria-label="File path to quarantine"
                      placeholder="Enter or browse file path to move into non-executable vault"
                      value={quarantineInputPath}
                      onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                        setQuarantineInputPath(ev.target.value)
                      }
                      className="vg-input-grow"
                    />
                    <button
                      type="button"
                      data-testid="extras.quarantine_browse"
                      title={UI_STRINGS.tooltips.browsePath}
                      onClick={(): void => {
                        void bridge.pickScanTarget().then((picked) => {
                          if (picked) {
                            setQuarantineInputPath(picked);
                          }
                        });
                      }}
                    >
                      Browse...
                    </button>
                    <button
                      type="button"
                      data-testid="extras.quarantine_btn"
                      className="ui-btn-danger"
                      disabled={!quarantineInputPath.trim()}
                      title={UI_STRINGS.tooltips.extrasQuarantineBtn}
                      onClick={(): void => {
                        void bridge
                          .quarantineFile(quarantineInputPath.trim(), "Manual quarantine")
                          .then(async (rec) => {
                            setStatusNote(`Quarantined ${rec.original_path} to vault.`);
                            setQuarantineInputPath("");
                            setExtrasSnap(await bridge.getExtrasSnapshot());
                          })
                          .catch((err: unknown) =>
                            setErrorText(err instanceof Error ? err.message : String(err)),
                          );
                      }}
                    >
                      Quarantine file
                    </button>
                  </div>

                  {(extrasSnap?.quarantine || []).map((q) => (
                    <div key={q.id} className="vg-row-divider vg-flex-between">
                      <div>
                        <strong className="ui-selectable-text">{q.original_path}</strong>
                        <div className="vg-mono vg-muted-xs ui-selectable-text">
                          SHA-256: {q.sha256} | Reason: {q.reason}
                        </div>
                      </div>
                      <button
                        type="button"
                        data-testid="extras.restore_btn"
                        title={UI_STRINGS.tooltips.extrasRestoreBtn}
                        onClick={(): void => {
                          void bridge
                            .restoreQuarantine(q.id)
                            .then(async (dest) => {
                              setStatusNote(`Restored quarantined file to ${dest}.`);
                              setExtrasSnap(await bridge.getExtrasSnapshot());
                            })
                            .catch((err: unknown) =>
                              setErrorText(err instanceof Error ? err.message : String(err)),
                            );
                        }}
                      >
                        Restore
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>
      )}

      <MaskRevealDialog
        open={pendingConfirm !== null}
        title={UI_STRINGS.desktop.confirmTitle}
        closeLabel={UI_STRINGS.closeLabel}
        closeTooltip={UI_STRINGS.tooltips.closeDialog}
        onClose={(): void => setPendingConfirm(null)}
      >
        <div className="vg-stack-sm">
          <p className="ui-selectable-text">{pendingConfirm?.label}</p>
          <button
            type="button"
            data-testid="confirm.proceed"
            className="ui-btn-danger"
            title={UI_STRINGS.tooltips.confirmProceed}
            onClick={(): void => {
              const target = pendingConfirm;
              setPendingConfirm(null);
              if (target) {
                void target.run().catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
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
          <div className="vg-stack-sm">
            <a
              data-testid="downloads.browser"
              href={NATIVE_DOWNLOAD_LINKS[0].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn vg-btn-link"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[0].platform}</span>
              <span>{NATIVE_DOWNLOAD_LINKS[0].label}</span>
            </a>
            <a
              data-testid="downloads.windows"
              href={NATIVE_DOWNLOAD_LINKS[1].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn vg-btn-link"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[1].platform}</span>
              <span>{NATIVE_DOWNLOAD_LINKS[1].label}</span>
            </a>
            <a
              data-testid="downloads.macos"
              href={NATIVE_DOWNLOAD_LINKS[2].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn vg-btn-link"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[2].platform}</span>
              <span>{NATIVE_DOWNLOAD_LINKS[2].label}</span>
            </a>
            <a
              data-testid="downloads.linux"
              href={NATIVE_DOWNLOAD_LINKS[3].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn vg-btn-link"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[3].platform}</span>
              <span>{NATIVE_DOWNLOAD_LINKS[3].label}</span>
            </a>
            <a
              data-testid="downloads.android"
              href={NATIVE_DOWNLOAD_LINKS[4].href}
              target="_blank"
              rel="noreferrer"
              title={UI_STRINGS.tooltips.downloadPlatform}
              className="ui-btn vg-btn-link"
            >
              <span>{NATIVE_DOWNLOAD_LINKS[4].platform}</span>
              <span>{NATIVE_DOWNLOAD_LINKS[4].label}</span>
            </a>
          </div>
        </MaskRevealDialog>
      )}
    </div>
  );
}
