import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Box,
  Download,
  ExternalLink,
  Moon,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Unlock,
  UserCheck,
} from "lucide-react";
import { AppControlsPanel, type ControlTargetMode } from "./components/AppControlsPanel";
import type { BatchProgressState } from "./components/InstalledProgramsPanel";
import { IconCrossfade, MaskRevealDialog, useConfirmPulse } from "./components/MotionPrimitives";
import { SandboxPanel } from "./components/SandboxPanel";
import { ScannerWorkspace, type CheckMode } from "./components/ScannerWorkspace";
import {
  fetchDownloadUrlInBrowser,
  fetchPublicGitHubRepo,
  looksLikeDownloadableFileUrl,
  parseGitHubRepoUrl,
} from "./lib/githubFetch";
import { buildReportFilename, downloadBlob, formatReportMarkdown, serializeReportJson } from "./lib/reportExport";
import { createRuntimeBridge, type RuntimeBridge } from "./lib/scannerBridge";
import { resolveVirusTotalTarget, VT_URL_SUBMISSION_URL } from "./lib/virustotal";
import {
  createVirusTotalFolderZip,
  virusTotalFolderZipName,
  VT_MAX_DISK_BYTES,
  VT_MAX_PICKED_BYTES,
  type VirusTotalLocalTarget,
  type VirusTotalUploadInput,
} from "./lib/virusTotalUpload";
import { NATIVE_DOWNLOAD_LINKS, UI_STRINGS, defaultScanToolConfig } from "./strings";
import type {
  AdminHolderEntry,
  AdminSnapshot,
  AppDiscoveryTier,
  BatchAdminRevokeItem,
  ExternalToolAvailability,
  InstalledAppCandidate,
  PlatformCapability,
  SandboxAppRule,
  SandboxInfo,
  ScanReport,
  ScanToolConfig,
  SystemFirewallRule,
  VirtualFileInput,
  VirusTotalReview,
} from "./types";

type ActiveTab = "check" | "controls" | "sandbox";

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
  const [scanConfig, setScanConfig] = useState<ScanToolConfig>(() => defaultScanToolConfig("deep"));
  const [appListTier, setAppListTier] = useState<AppDiscoveryTier>("user_apps");
  const [externalTools, setExternalTools] = useState<ExternalToolAvailability[]>([]);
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
  const [sessionUnlocked, setSessionUnlocked] = useState<boolean>(false);
  const [sandboxInfo, setSandboxInfo] = useState<SandboxInfo | null>(null);
  const [controlsTargetMode, setControlsTargetMode] = useState<ControlTargetMode>("both");
  const [netAppPath, setNetAppPath] = useState<string>("");
  const [netMedium, setNetMedium] = useState<string>("all");
  const [netRules, setNetRules] = useState<SystemFirewallRule[]>([]);
  const [sandboxExe, setSandboxExe] = useState<string>("");
  const [sandboxGroupName, setSandboxGroupName] = useState<string>("");
  const [sandboxPreset, setSandboxPreset] = useState<string>("strict_offline");
  const [sandboxAllowNet, setSandboxAllowNet] = useState<boolean>(false);
  const [sandboxAllowCameraMic, setSandboxAllowCameraMic] = useState<boolean>(false);
  const [sandboxAllowClipboard, setSandboxAllowClipboard] = useState<boolean>(false);
  const [sandboxAllowChild, setSandboxAllowChild] = useState<boolean>(false);
  const [sandboxAllowDevices, setSandboxAllowDevices] = useState<boolean>(false);
  const [sandboxSharedFolder, setSandboxSharedFolder] = useState<string>("");
  const [sandboxCreateShortcut, setSandboxCreateShortcut] = useState<boolean>(true);
  const [sandboxTryIfeo, setSandboxTryIfeo] = useState<boolean>(true);
  const [sandboxMemoryMb, setSandboxMemoryMb] = useState<number>(512);
  const [sandboxTimeLimitSecs, setSandboxTimeLimitSecs] = useState<number>(0);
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
  const [vtLocal, setVtLocal] = useState<VirusTotalLocalTarget | null>(null);
  const [vtUploadedUrl, setVtUploadedUrl] = useState<string | null>(null);
  const [vtUploading, setVtUploading] = useState<boolean>(false);
  const scanEpoch = useRef(0);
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
    setSessionUnlocked(Boolean(snap.is_app_elevated || snap.session_unlocked));
  }, [bridge]);

  const tierCounts = useMemo<Record<AppDiscoveryTier, number>>(() => {
    let user = 0;
    let desktop = 0;
    for (const app of installedApps) {
      const t = app.tier || "user_apps";
      if (t === "user_apps") {
        user += 1;
        desktop += 1;
      } else if (t === "desktop_apps") {
        desktop += 1;
      }
    }
    return {
      user_apps: user > 0 ? user : installedApps.length,
      desktop_apps: desktop > 0 ? desktop : installedApps.length,
      system_all: installedApps.length,
    };
  }, [installedApps]);

  const tieredInstalledApps = useMemo(() => {
    if (appListTier === "system_all") {
      return installedApps;
    }
    if (appListTier === "desktop_apps") {
      return installedApps.filter((app) => (app.tier || "user_apps") !== "system_all");
    }
    const onlyUser = installedApps.filter((app) => (app.tier || "user_apps") === "user_apps");
    return onlyUser.length > 0 ? onlyUser : installedApps;
  }, [installedApps, appListTier]);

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
      .getExternalTools()
      .then((tools) => {
        if (mounted) {
          setExternalTools(Array.isArray(tools) ? tools : []);
        }
      })
      .catch(() => {
        // Non-fatal tool list fallback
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
    if (activeTab === "controls") {
      void refreshNetworkRules().catch((err: unknown) =>
        setErrorText(err instanceof Error ? err.message : String(err)),
      );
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
    }
  }, [bridge, activeTab, refreshNetworkRules, refreshAdminSnapshot]);

  const handleUnlockSession = useCallback(async (): Promise<void> => {
    setErrorText(null);
    await bridge.unlockAdminSession();
    setSessionUnlocked(true);
    setStatusNote("Admin session unlocked; changes now apply right away without extra prompts.");
    triggerPulse();
    await refreshAdminSnapshot();
  }, [bridge, refreshAdminSnapshot, triggerPulse]);

  const handleLockSession = useCallback(async (): Promise<void> => {
    await bridge.lockAdminSession();
    setSessionUnlocked(Boolean(adminSnap?.is_app_elevated));
    setStatusNote("Admin session locked.");
  }, [adminSnap?.is_app_elevated, bridge]);

  const resetScanReview = useCallback((): number => {
    setReport(null);
    setVtReview(null);
    setVtLocal(null);
    setVtUploadedUrl(null);
    setVtChecking(false);
    setVtUploading(false);
    setLastScannedUrl(null);
    setLastScannedDiskPath(null);
    return ++scanEpoch.current;
  }, []);

  const maybeAutoFetchVirusTotal = useCallback(
    async (scanned: ScanReport, sourceUrl: string | null, epoch: number): Promise<void> => {
      const target = resolveVirusTotalTarget(scanned, sourceUrl);
      if (!scanConfig.use_virustotal || !target) {
        return;
      }
      const key = vtApiKey.trim();
      setVtChecking(true);
      try {
        const res = target.kind === "url"
          ? await bridge.checkVirusTotalUrl(target.value, key, false)
          : await bridge.checkVirusTotal(target.value, key);
        if (scanEpoch.current === epoch) setVtReview(res);
      } catch {
        // Keep manual VT actions available if lookup fails.
      } finally {
        if (scanEpoch.current === epoch) setVtChecking(false);
      }
    },
    [bridge, scanConfig.use_virustotal, vtApiKey],
  );

  const handleScanSingleFile = useCallback(
    async (file: File): Promise<void> => {
      setScanning(true);
      setErrorText(null);
      const epoch = resetScanReview();
      try {
        const largeBrowserThreshold = 128 * 1024 * 1024;
        const result =
          bridge.mode === "browser" && file.size > largeBrowserThreshold
            ? await bridge.scanLargeBrowserFile(file, scanConfig)
            : await bridge.scanBytes(file.name, new Uint8Array(await file.arrayBuffer()), scanConfig);
        if (scanEpoch.current !== epoch) return;
        setReport(result);
        setVtLocal({ kind: "file", name: file.name, file, sha256: result.sha256 });
        triggerPulse();
        void maybeAutoFetchVirusTotal(result, null, epoch);
      } catch (err) {
        if (scanEpoch.current === epoch) setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        if (scanEpoch.current === epoch) setScanning(false);
      }
    },
    [bridge, maybeAutoFetchVirusTotal, resetScanReview, scanConfig, triggerPulse],
  );

  const handleScanPath = useCallback(
    async (pathToScan: string): Promise<void> => {
      const cleaned = pathToScan.trim();
      if (!cleaned) {
        return;
      }
      setScanning(true);
      setErrorText(null);
      const epoch = resetScanReview();
      try {
        const result = await bridge.scanPath(cleaned, scanConfig);
        if (scanEpoch.current !== epoch) return;
        setReport(result);
        setLastScannedDiskPath(cleaned);
        setVtLocal(result.detected_type === "source_repo"
          ? { kind: "folder_on_disk", name: result.target_name }
          : { kind: "disk", name: result.target_name, path: cleaned, sha256: result.sha256, size: result.size_bytes });
        triggerPulse();
        void maybeAutoFetchVirusTotal(result, null, epoch);
      } catch (err) {
        if (scanEpoch.current === epoch) setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        if (scanEpoch.current === epoch) setScanning(false);
      }
    },
    [bridge, maybeAutoFetchVirusTotal, resetScanReview, scanConfig, triggerPulse],
  );

  const handleScanFolderFiles = useCallback(
    async (folderName: string, fileList: File[]): Promise<void> => {
      setScanning(true);
      setErrorText(null);
      const epoch = resetScanReview();
      try {
        const entries: VirtualFileInput[] = [];
        let size = 0;
        for (const file of fileList.slice(0, 200)) {
          const path = file.webkitRelativePath || file.name;
          if (/(\/|^)(\.git|\.toolchain|\.gradle|node_modules|target|__pycache__|\.venv)(\/|$)/.test(path)) {
            continue;
          }
          const buf = new Uint8Array(await file.arrayBuffer());
          entries.push({ path, data: Array.from(buf) });
          size += buf.length;
        }
        const result = await bridge.scanTree(folderName, entries, scanConfig);
        if (scanEpoch.current !== epoch) return;
        setReport(result);
        setVtLocal(entries.length && size <= VT_MAX_PICKED_BYTES && !result.truncated_reason
          ? { kind: "folder", name: folderName, entries }
          : { kind: "folder_on_disk", name: folderName });
        triggerPulse();
      } catch (err) {
        if (scanEpoch.current === epoch) setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        if (scanEpoch.current === epoch) setScanning(false);
      }
    },
    [bridge, resetScanReview, scanConfig, triggerPulse],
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
      const epoch = resetScanReview();
      try {
        const gh = parseGitHubRepoUrl(raw);
        let result: ScanReport;
        if (gh) {
          const fetched = await fetchPublicGitHubRepo(raw, (msg) => setStatusNote(msg));
          result = await bridge.scanTree(fetched.rootName, fetched.entries, scanConfig);
          if (fetched.truncatedNote && !result.truncated_reason) {
            result.truncated_reason = fetched.truncatedNote;
          }
          setStatusNote(null);
        } else if (bridge.mode === "browser" && looksLikeDownloadableFileUrl(raw)) {
          const downloaded = await fetchDownloadUrlInBrowser(raw, (msg) => setStatusNote(msg));
          setStatusNote(null);
          if (downloaded) {
            result = await bridge.scanBytes(downloaded.fileName, downloaded.bytes, scanConfig);
            if (!result.origin_hint) {
              result.origin_hint = `Downloaded from ${raw}`;
            }
          } else {
            result = await bridge.scanUrl(raw, scanConfig);
            result.tool_checks = [
              ...(result.tool_checks || []),
              {
                id: "url_download",
                label: "Remote File Fetch & Scan",
                description: "Downloads remote installers or files safely without executing them.",
                status: "unavailable",
                summary:
                  "This server blocked direct browser download (CORS). Use the VibeGuard Desktop app to download & inspect the actual binary bytes cleanly.",
              },
            ];
          }
        } else {
          if (bridge.mode === "desktop") {
            setStatusNote("Fetching & inspecting linked target cleanly (never executes)...");
          }
          result = await bridge.scanUrl(raw, scanConfig);
          setStatusNote(null);
        }
        if (scanEpoch.current !== epoch) return;
        setLastScannedUrl(raw);
        setReport(result);
        triggerPulse();
        void maybeAutoFetchVirusTotal(result, raw, epoch);
      } catch (err) {
        if (scanEpoch.current === epoch) setErrorText(err instanceof Error ? err.message : String(err));
      } finally {
        if (scanEpoch.current === epoch) setScanning(false);
      }
      return;
    }

    await handleScanPath(raw);
  }, [bridge, handleScanPath, maybeAutoFetchVirusTotal, omnibarValue, resetScanReview, scanConfig, triggerPulse]);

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
        const res = await bridge.scanPath(app.executable_path, scanConfig);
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
    [bridge, scanConfig, triggerPulse, vtApiKey],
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
          const res = await bridge.scanPath(app.executable_path, scanConfig);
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
    [bridge, scanConfig, triggerPulse, vtApiKey],
  );

  const handleCheckVirusTotal = async (submitIfMissing: boolean = false): Promise<void> => {
    const target = report && resolveVirusTotalTarget(report, lastScannedUrl);
    if (!target || (submitIfMissing && target.kind !== "url")) return;
    const epoch = scanEpoch.current;
    setVtChecking(true);
    setErrorText(null);
    try {
      if (submitIfMissing && (bridge.mode === "browser" || !vtApiKey.trim())) {
        await bridge.openExternalUrl(VT_URL_SUBMISSION_URL);
        return;
      }
      const res = target.kind === "url"
        ? await bridge.checkVirusTotalUrl(target.value, vtApiKey, submitIfMissing)
        : await bridge.checkVirusTotal(target.value, vtApiKey);
      if (scanEpoch.current === epoch) {
        setVtReview(res);
        triggerPulse();
      }
    } catch (err) {
      if (scanEpoch.current === epoch) setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (scanEpoch.current === epoch) setVtChecking(false);
    }
  };

  const vtDirectUpload = Boolean(bridge.submitVirusTotalFile && vtApiKey.trim() && vtLocal && (
    vtLocal.kind === "folder" ||
    (vtLocal.kind === "disk" && vtLocal.size > 0 && vtLocal.size <= VT_MAX_DISK_BYTES) ||
    (vtLocal.kind === "file" && vtLocal.file.size > 0 && vtLocal.file.size <= VT_MAX_PICKED_BYTES)
  ));

  const handleVirusTotalUpload = async (downloadZip: boolean): Promise<void> => {
    if (!vtLocal || vtUploading || (!downloadZip && !vtDirectUpload)) return;
    const epoch = scanEpoch.current;
    setVtUploading(true);
    setErrorText(null);
    try {
      let input: VirusTotalUploadInput;
      switch (vtLocal.kind) {
        case "folder": {
          const name = virusTotalFolderZipName(vtLocal.name);
          const zip = await createVirusTotalFolderZip(vtLocal.entries);
          if (scanEpoch.current !== epoch) return;
          if (downloadZip) {
            downloadBlob(name, new Blob([zip], { type: "application/zip" }));
            triggerPulse();
            return;
          }
          input = { kind: "bytes", name, bytes: Array.from(zip) };
          break;
        }
        case "disk":
          input = { kind: "disk", path: vtLocal.path, sha256: vtLocal.sha256 };
          break;
        case "file":
          input = {
            kind: "bytes", name: vtLocal.name, sha256: vtLocal.sha256,
            bytes: Array.from(new Uint8Array(await vtLocal.file.arrayBuffer())),
          };
          break;
        case "folder_on_disk":
          return;
      }
      if (scanEpoch.current !== epoch || downloadZip || !bridge.submitVirusTotalFile) return;
      const receipt = await bridge.submitVirusTotalFile(input, vtApiKey);
      if (scanEpoch.current === epoch) {
        setVtUploadedUrl(receipt.report_url);
        triggerPulse();
      }
    } catch (err) {
      if (scanEpoch.current === epoch) setErrorText(err instanceof Error ? err.message : String(err));
    } finally {
      if (scanEpoch.current === epoch) setVtUploading(false);
    }
  };

  const handleSaveVtApiKey = async (): Promise<void> => {
    setErrorText(null);
    try {
      await bridge.saveVtApiKey(vtApiKey);
      setStatusNote("Saved VirusTotal API key on this PC.");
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
      tip: "Check files, shortcuts, links, folders, or installed apps",
      Icon: ShieldCheck,
    },
    {
      id: "controls",
      testId: "nav.controls",
      label: UI_STRINGS.tabs.controls,
      tip: "Block or allow internet access and control Admin rights together or individually",
      Icon: UserCheck,
    },
    {
      id: "sandbox",
      testId: "nav.sandbox",
      label: UI_STRINGS.tabs.sandbox,
      tip: "Run questionable apps inside an isolated safety bubble",
      Icon: Box,
    },
  ];

  return (
    <div className="min-h-screen bg-[var(--ui-bg)] text-[var(--ui-text)] md:flex">
      <aside className="flex flex-col justify-between border-b border-[var(--ui-border)] bg-[var(--ui-sidebar)] p-4 md:sticky md:top-0 md:h-screen md:w-64 md:shrink-0 md:border-r md:border-b-0">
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

          <nav className="flex flex-wrap gap-1.5 md:flex-col" aria-label="Main sections">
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
              data-testid="nav.controls"
              aria-pressed={activeTab === "controls"}
              title={navItems[1].tip}
              onClick={(): void => setActiveTab("controls")}
              className={
                activeTab === "controls"
                  ? "ui-btn-primary justify-start border-0 md:w-full"
                  : "justify-start border-0 text-[var(--ui-muted)] md:w-full"
              }
            >
              <UserCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{UI_STRINGS.tabs.controls}</span>
            </button>
            <button
              type="button"
              data-testid="nav.sandbox"
              aria-pressed={activeTab === "sandbox"}
              title={navItems[2].tip}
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
          </nav>
        </div>

        <div className="mt-4 space-y-2 border-t border-[var(--ui-border)] pt-4">
          {bridge.mode === "desktop" && (
            <div className="rounded-xl bg-[var(--ui-surface-2)] px-3 py-2 text-xs text-[var(--ui-muted)] ui-selectable-text">
              <div>Blocked apps online: {activeBlockedCount}</div>
              <div>Admin mode: {sessionUnlocked ? "Unlocked for session" : "Prompts when needed"}</div>
            </div>
          )}

          <div className="flex flex-col gap-2">
            {bridge.mode === "desktop" && !sessionUnlocked && (
              <button
                type="button"
                data-testid="sidebar.unlock_admin"
                title={UI_STRINGS.tooltips.sessionUnlock}
                onClick={(): void => {
                  void handleUnlockSession().catch((err: unknown) =>
                    setErrorText(err instanceof Error ? err.message : String(err)),
                  );
                }}
                className="w-full justify-start whitespace-nowrap"
              >
                <Unlock className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Unlock Admin once</span>
              </button>
            )}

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
                    .then((cleared) => setStatusNote(`Turned off ${cleared} active VibeGuard rule(s).`))
                    .catch((err: unknown) =>
                      setErrorText(err instanceof Error ? err.message : String(err)),
                    );
                }}
                className="w-full justify-start whitespace-nowrap"
              >
                <RotateCcw className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Undo all changes</span>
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
              className="flex items-center justify-between gap-3 rounded-xl border px-4 py-3 text-sm ui-selectable-text"
              style={{
                borderColor: "var(--ui-success)",
                backgroundColor: "var(--ui-success-soft)",
              }}
            >
              <span>{statusNote}</span>
              <button
                type="button"
                data-testid="status.dismiss"
                title="Dismiss status message"
                onClick={(): void => setStatusNote(null)}
                className="border-0 bg-transparent text-xs text-[var(--ui-muted)]"
              >
                Dismiss
              </button>
            </div>
          )}

          {errorText && (
            <div
              role="alert"
              className="flex items-start justify-between gap-3 rounded-xl border px-4 py-3 text-sm ui-selectable-text"
              style={{
                borderColor: "var(--ui-danger)",
                backgroundColor: "var(--ui-danger-soft)",
                color: "var(--ui-danger)",
              }}
            >
              <div className="flex items-start gap-2">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{errorText}</span>
              </div>
              <button
                type="button"
                data-testid="error.dismiss"
                title="Dismiss alert"
                onClick={(): void => setErrorText(null)}
                className="border-0 bg-transparent text-xs text-[var(--ui-danger)]"
              >
                Dismiss
              </button>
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
              scanConfig={scanConfig}
              onChangeScanConfig={setScanConfig}
              externalTools={externalTools}
              dragging={dragging}
              scanning={scanning}
              report={report}
              lastScannedDiskPath={lastScannedDiskPath}
              lastScannedUrl={lastScannedUrl}
              omnibarValue={omnibarValue}
              onChangeOmnibar={setOmnibarValue}
              capabilities={capabilities}
              installedApps={tieredInstalledApps}
              appTier={appListTier}
              tierCounts={tierCounts}
              onChangeAppTier={setAppListTier}
              programResults={programResults}
              programVtResults={programVtResults}
              scanningProgramPath={scanningProgramPath}
              batchProgress={batchProgress}
              vtApiKey={vtApiKey}
              onChangeVtApiKey={setVtApiKey}
              vtReview={vtReview}
              vtChecking={vtChecking}
              vtLocal={vtLocal}
              vtDirectUpload={vtDirectUpload}
              vtUploading={vtUploading}
              vtUploadedUrl={vtUploadedUrl}
              onVtUpload={handleVirusTotalUpload}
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
              onExportJson={(rep): void => {
                const name = buildReportFilename(rep, "json");
                void bridge
                  .saveReport(name, serializeReportJson(rep), "json")
                  .then((savedPath) => {
                    if (savedPath) {
                      setStatusNote(`Saved report to ${savedPath}`);
                    }
                  })
                  .catch((err: unknown) =>
                    setErrorText(err instanceof Error ? err.message : String(err)),
                  );
              }}
              onExportMd={(rep): void => {
                const name = buildReportFilename(rep, "md");
                void bridge
                  .saveReport(name, formatReportMarkdown(rep, lastScannedUrl), "md")
                  .then((savedPath) => {
                    if (savedPath) {
                      setStatusNote(`Saved report summary to ${savedPath}`);
                    }
                  })
                  .catch((err: unknown) =>
                    setErrorText(err instanceof Error ? err.message : String(err)),
                  );
              }}
              onOpenDownloadsModal={(): void => setDownloadsModalOpen(true)}
              onSendToSandbox={(exePath, appName): void => {
                setSandboxExe(exePath);
                setSandboxGroupName(appName);
                setActiveTab("sandbox");
              }}
              onSendToNetwork={(exePath): void => {
                setNetAppPath(exePath);
                setControlsTargetMode("internet");
                setActiveTab("controls");
              }}
              onRefreshPrograms={(): void => {
                void refreshInstalledApps();
              }}
              onScanOneProgram={handleScanOneProgram}
              onScanProgramBatch={handleScanProgramBatch}
              onCancelBatch={(): void => {
                batchCancelRef.current = true;
              }}
              onSelectProgramDossier={(rep, exePath): void => {
                resetScanReview();
                setScanning(false);
                setReport(rep);
                setLastScannedDiskPath(exePath);
                setVtLocal({ kind: "disk", name: rep.target_name, path: exePath, sha256: rep.sha256, size: rep.size_bytes });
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

          {activeTab === "controls" && bridge.mode === "desktop" && (
            <AppControlsPanel
              initialMode={controlsTargetMode}
              appPath={netAppPath}
              onChangeAppPath={setNetAppPath}
              medium={netMedium}
              onChangeMedium={setNetMedium}
              installedApps={tieredInstalledApps}
              appTier={appListTier}
              tierCounts={tierCounts}
              onChangeAppTier={setAppListTier}
              rules={netRules}
              snapshot={adminSnap}
              sessionUnlocked={sessionUnlocked}
              onRefreshAll={async (): Promise<void> => {
                await Promise.all([refreshNetworkRules(), refreshAdminSnapshot()]);
              }}
              onUnlockSession={handleUnlockSession}
              onLockSession={handleLockSession}
              onBrowseExe={async (): Promise<void> => {
                const picked = await bridge.pickExecutable();
                if (picked) {
                  setNetAppPath(picked);
                }
              }}
              onApplyCombined={async (appPaths, netAction, adminAction, durationSecs): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.applyCombinedAppAccess(
                  appPaths,
                  netAction,
                  netMedium,
                  adminAction,
                  durationSecs,
                );
                setStatusNote(msg);
                await refreshNetworkRules();
                await refreshAdminSnapshot();
                triggerPulse();
              }}
              onApplyBlockBatch={async (appPaths, secs): Promise<void> => {
                setErrorText(null);
                const msg =
                  appPaths.length === 1
                    ? await bridge.applyNetworkBlock(`rule-${Date.now()}`, appPaths[0], netMedium, secs)
                    : await bridge.applyNetworkBlockBatch(appPaths, netMedium, secs);
                setStatusNote(msg);
                await refreshNetworkRules();
                triggerPulse();
              }}
              onApplyTempAllowBatch={async (appPaths, secs): Promise<void> => {
                setErrorText(null);
                const msg =
                  appPaths.length === 1
                    ? await bridge.applyTempAllow(`allow-${Date.now()}`, appPaths[0], secs)
                    : await bridge.applyTempAllowBatch(appPaths, secs);
                setStatusNote(msg);
                await refreshNetworkRules();
                triggerPulse();
              }}
              onGrantTempAdmin={async (exePath, durationSecs, launchNow): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.grantAdminTemp(exePath, durationSecs, launchNow);
                setStatusNote(msg);
                await refreshAdminSnapshot();
                triggerPulse();
              }}
              onGrantBatch={async (exePaths, durationSecs): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.grantAdminBatch(exePaths, durationSecs);
                setStatusNote(msg);
                await refreshAdminSnapshot();
                triggerPulse();
              }}
              onToggleRule={async (ruleName, enable): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.toggleOsFirewallRule(ruleName, enable);
                setStatusNote(msg);
                await refreshNetworkRules();
              }}
              onBatchMutateRules={async (ruleNames, mode): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.batchMutateOsFirewallRules(ruleNames, mode);
                setStatusNote(msg);
                await refreshNetworkRules();
              }}
              onRemoveRule={async (ruleName, policyId): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.removeOsFirewallRule(ruleName, policyId);
                setStatusNote(msg);
                await refreshNetworkRules();
              }}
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
              onRevokeBatch={async (items: BatchAdminRevokeItem[], durationSecs): Promise<void> => {
                setErrorText(null);
                const msg = await bridge.revokeAdminBatch(items, durationSecs);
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
              onFreezePid={async (pid, name): Promise<void> => {
                setPendingConfirm({
                  label: `Pause running program ${name}?`,
                  run: async (): Promise<void> => {
                    await bridge.mutateGroup("freeze", [pid]);
                    setStatusNote(`Paused ${name}.`);
                    await refreshAdminSnapshot();
                  },
                });
              }}
              onStopPid={async (pid, name): Promise<void> => {
                setPendingConfirm({
                  label: `Close running program ${name}?`,
                  run: async (): Promise<void> => {
                    await bridge.mutateGroup("stop", [pid]);
                    setStatusNote(`Closed ${name}.`);
                    await refreshAdminSnapshot();
                  },
                });
              }}
              onPanicLockdown={(): void =>
                setPendingConfirm({
                  label: "Block all internet traffic across your computer right now?",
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
                await Promise.all([refreshNetworkRules(), refreshAdminSnapshot()]);
              }}
            />
          )}

          {activeTab === "sandbox" && bridge.mode === "desktop" && (
            <SandboxPanel
              sandboxInfo={sandboxInfo}
              installedApps={tieredInstalledApps}
              appTier={appListTier}
              tierCounts={tierCounts}
              onChangeAppTier={setAppListTier}
              sandboxApps={sandboxApps}
              sandboxExe={sandboxExe}
              onChangeExe={setSandboxExe}
              sandboxGroupName={sandboxGroupName}
              onChangeGroupName={setSandboxGroupName}
              sandboxPreset={sandboxPreset}
              onChangePreset={setSandboxPreset}
              allowNet={sandboxAllowNet}
              onChangeAllowNet={setSandboxAllowNet}
              allowCameraMic={sandboxAllowCameraMic}
              onChangeAllowCameraMic={setSandboxAllowCameraMic}
              allowClipboard={sandboxAllowClipboard}
              onChangeAllowClipboard={setSandboxAllowClipboard}
              allowChild={sandboxAllowChild}
              onChangeAllowChild={setSandboxAllowChild}
              allowDevices={sandboxAllowDevices}
              onChangeAllowDevices={setSandboxAllowDevices}
              sharedFolder={sandboxSharedFolder}
              onChangeSharedFolder={setSandboxSharedFolder}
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
                  if (!sandboxGroupName.trim()) {
                    setSandboxGroupName(stem);
                  }
                }
              }}
              onLaunchOnce={async (): Promise<void> => {
                setErrorText(null);
                const target = sandboxExe.trim();
                const pid = await bridge.launchSandboxed(target, sandboxPreset, sandboxAllowNet, {
                  allowCameraMic: sandboxAllowCameraMic,
                  allowClipboard: sandboxAllowClipboard,
                  allowChildProcesses: sandboxAllowChild,
                  allowDevices: sandboxAllowDevices,
                  memoryLimitMb: sandboxMemoryMb,
                  timeLimitSecs: sandboxTimeLimitSecs > 0 ? sandboxTimeLimitSecs : 0,
                  sharedFolder: sandboxSharedFolder.trim() || null,
                });
                setStatusNote(`Started inside VibeGuard safety sandbox (PID ${pid}).`);
                triggerPulse();
              }}
              onSaveGroup={async (targets): Promise<void> => {
                setErrorText(null);
                const groupLabel =
                  sandboxGroupName.trim() || (targets.length === 1 ? targets[0].app_name : "My Sandboxed Apps");
                const note = await bridge.saveSandboxGroup({
                  group_name: groupLabel,
                  targets,
                  preset: sandboxPreset,
                  allow_network: sandboxAllowNet,
                  allow_camera_mic: sandboxAllowCameraMic,
                  allow_clipboard: sandboxAllowClipboard,
                  allow_child_processes: sandboxAllowChild,
                  allow_devices: sandboxAllowDevices,
                  memory_limit_mb: sandboxMemoryMb,
                  time_limit_secs: sandboxTimeLimitSecs > 0 ? sandboxTimeLimitSecs : null,
                  shared_folder: sandboxSharedFolder.trim() || null,
                  create_desktop_shortcut: sandboxCreateShortcut,
                  try_ifeo_intercept: sandboxTryIfeo,
                });
                setStatusNote(note);
                setSandboxApps(await bridge.listSandboxApps());
                triggerPulse();
              }}
              onLaunchRule={async (rule): Promise<void> => {
                const pid = await bridge.launchSandboxApp(rule.id);
                setStatusNote(`Opened ${rule.app_name} inside safety sandbox (PID ${pid}).`);
              }}
              onRemoveRule={async (rule): Promise<void> => {
                await bridge.removeSandboxApp(rule.id);
                setSandboxApps(await bridge.listSandboxApps());
                setStatusNote(`Removed sandbox wrapper for ${rule.app_name}.`);
              }}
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
