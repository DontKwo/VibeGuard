import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ExpandMorph,
  IconCrossfade,
  MaskRevealDialog,
  MoreOptionsMenu,
  RubberBandScroll,
  WheelSafeNumberInput,
  useConfirmPulse,
} from "./components/MotionPrimitives";
import { fetchPublicGitHubRepo } from "./lib/githubFetch";
import { exportScanReportJson, exportScanReportMarkdown } from "./lib/reportExport";
import { createRuntimeBridge, type RuntimeBridge } from "./lib/scannerBridge";
import { buildVirusTotalFileUrl, buildVirusTotalSearchUrl } from "./lib/virustotal";
import { NATIVE_DOWNLOAD_LINKS, UI_STRINGS } from "./strings";
import type {
  AdminSnapshot,
  ExtrasSnapshot,
  InstalledAppCandidate,
  PlatformCapability,
  ProcessEntry,
  ProcessGroup,
  SandboxAppRule,
  SandboxInfo,
  ScanReport,
  VerdictKind,
  VirtualFileInput,
  VirusTotalReview,
} from "./types";

type ActiveTab = "check" | "network" | "processes" | "admin" | "sandbox" | "extras";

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
  const [dragging, setDragging] = useState<boolean>(false);
  const [scanning, setScanning] = useState<boolean>(false);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [repoUrl, setRepoUrl] = useState<string>("");
  const [capabilities, setCapabilities] = useState<PlatformCapability[]>([]);
  const [processes, setProcesses] = useState<ProcessEntry[]>([]);
  const [groups, setGroups] = useState<ProcessGroup[]>([]);
  const [adminSnap, setAdminSnap] = useState<AdminSnapshot | null>(null);
  const [sandboxInfo, setSandboxInfo] = useState<SandboxInfo | null>(null);
  const [extrasSnap, setExtrasSnap] = useState<ExtrasSnapshot | null>(null);
  const [netAppPath, setNetAppPath] = useState<string>("");
  const [netMedium, setNetMedium] = useState<string>("all");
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
  const [sandboxApps, setSandboxApps] = useState<SandboxAppRule[]>([]);
  const [vtApiKey, setVtApiKey] = useState<string>("");
  const [vtReview, setVtReview] = useState<VirusTotalReview | null>(null);
  const [vtChecking, setVtChecking] = useState<boolean>(false);
  const [lastScannedUrl, setLastScannedUrl] = useState<string | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<{ label: string; run: () => Promise<void> } | null>(null);
  const [detailsOpen, setDetailsOpen] = useState<boolean>(true);
  const [downloadsModalOpen, setDownloadsModalOpen] = useState<boolean>(false);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const { pulseProps, triggerPulse } = useConfirmPulse();

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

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
    return () => {
      mounted = false;
    };
  }, [bridge]);

  useEffect(() => {
    if (bridge.mode !== "desktop") {
      return;
    }
    if (activeTab === "processes") {
      bridge
        .listProcesses()
        .then((res) => {
          setProcesses(res.processes);
          setGroups(res.groups);
        })
        .catch((err: unknown) => setErrorText(err instanceof Error ? err.message : String(err)));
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
      bridge
        .listInstalledApps()
        .then((apps) => setInstalledApps(Array.isArray(apps) ? apps : []))
        .catch(() => {
          // Non-fatal candidate list failure
        });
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
  }, [bridge, activeTab]);

  const handleScanSingleFile = useCallback(
    async (file: File): Promise<void> => {
      setScanning(true);
      setErrorText(null);
      setVtReview(null);
      setLastScannedUrl(null);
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

  const handleScanFolderFiles = useCallback(
    async (folderName: string, fileList: File[]): Promise<void> => {
      setScanning(true);
      setErrorText(null);
      setVtReview(null);
      setLastScannedUrl(null);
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
      const msg = await bridge.applyNetworkBlock(`rule-${Date.now()}`, netAppPath, netMedium);
      setStatusNote(msg);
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
              whenActive={<span>D</span>}
              whenIdle={<span>L</span>}
              label={UI_STRINGS.themeToggleAria}
            />
            <span>{theme === "dark" ? UI_STRINGS.themeLightLabel : UI_STRINGS.themeDarkLabel}</span>
          </button>
          <button
            type="button"
            data-testid="downloads.open"
            data-frequency="occasional"
            onClick={(): void => setDownloadsModalOpen(true)}
          >
            {UI_STRINGS.downloadsHeading}
          </button>
        </div>
      </header>

      <nav className="vg-nav" aria-label="Primary controls">
        <button
          type="button"
          data-testid="nav.check"
          data-frequency="frequent"
          className={activeTab === "check" ? "ui-btn-primary" : undefined}
          aria-pressed={activeTab === "check"}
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
        <div className="vg-split">
          <section className="vg-panel" aria-label="Input scanner">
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

            <div className="vg-toolbar vg-mt-sm">
              <button
                type="button"
                data-testid="scan.folder_btn"
                data-frequency="occasional"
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

            <form onSubmit={handleScanRepoUrl} className="vg-toolbar vg-mt-md">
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

            <div className="vg-mt-md">
              <MoreOptionsMenu label={UI_STRINGS.moreOptionsLabel}>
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
                Select a file, package, archive, folder, or public GitHub URL to inspect content without executing it.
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
                    onClick={(): void => setDetailsOpen((prev) => !prev)}
                  >
                    {detailsOpen ? "Hide technical details" : "Show technical details"}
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
                          className="ui-btn"
                        >
                          {report.detected_type === "source_repo" && lastScannedUrl
                            ? UI_STRINGS.virustotal.openSearchBtn
                            : UI_STRINGS.virustotal.openReportBtn}
                        </a>
                        {report.detected_type !== "source_repo" && (
                          <button
                            type="button"
                            data-testid="virustotal.check_btn"
                            disabled={vtChecking}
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
                                className="ui-btn"
                              >
                                {UI_STRINGS.virustotal.uploadBtn}
                              </a>
                            </div>
                          )}
                        </div>
                      )}

                      <MoreOptionsMenu label={UI_STRINGS.virustotal.keyLabel}>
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
                    {report.findings.map((finding, idx) => (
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

      {activeTab !== "check" && (
        <section className="vg-panel" aria-label={activeTab}>
          {bridge.mode === "browser" ? (
            <div>
              <h2 className="vg-title-md">{UI_STRINGS.impossibleTitle}</h2>
              <p className="ui-selectable-text">{UI_STRINGS.impossibleBody}</p>
              <button
                type="button"
                data-testid="browser.open_downloads"
                className="ui-btn-primary"
                onClick={(): void => setDownloadsModalOpen(true)}
              >
                {UI_STRINGS.downloadsHeading}
              </button>
            </div>
          ) : (
            <div>
              <h2 className="vg-title-md">{UI_STRINGS.tabs[activeTab]}</h2>

              {activeTab === "network" && (
                <div className="vg-stack-sm vg-mt-sm">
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
                    <button
                      type="submit"
                      data-testid="net.apply_block"
                      className="ui-btn-primary"
                      disabled={!netAppPath.trim()}
                      title={UI_STRINGS.tooltips.applyNetBlock}
                    >
                      {UI_STRINGS.desktop.netApplyBtn}
                    </button>
                  </form>
                  <div className="vg-toolbar">
                    <button
                      type="button"
                      data-testid="net.panic_btn"
                      className="ui-btn-danger"
                      title={UI_STRINGS.tooltips.panicBtn}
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
                      title={UI_STRINGS.tooltips.undoAll}
                      onClick={(): void => {
                        void bridge.undoAll().then((cleared) => setStatusNote(`Cleared ${cleared} active rule(s).`));
                      }}
                    >
                      {UI_STRINGS.desktop.undoAllBtn}
                    </button>
                  </div>
                </div>
              )}

              {activeTab === "processes" && (
                <div className="vg-stack-sm vg-mt-sm">
                  <p className="vg-muted-sm ui-selectable-text">
                    Loaded {processes.length} processes across {groups.length} groups. Similar-name matches are marked hint only.
                  </p>
                  {groups.slice(0, 12).map((grp) => (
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
                          onClick={(): void => {
                            void bridge.mutateGroup("freeze", grp.pids).then((n) => setStatusNote(`Frozen ${n} process(es).`));
                          }}
                        >
                          {UI_STRINGS.desktop.freezeBtn}
                        </button>
                        <button
                          type="button"
                          data-testid="proc.resume_btn"
                          onClick={(): void => {
                            void bridge.mutateGroup("resume", grp.pids).then((n) => setStatusNote(`Resumed ${n} process(es).`));
                          }}
                        >
                          {UI_STRINGS.desktop.resumeBtn}
                        </button>
                        <button
                          type="button"
                          data-testid="proc.stop_btn"
                          className="ui-btn-danger"
                          onClick={(): void =>
                            setPendingConfirm({
                              label: `Stop ${grp.pids.length} process(es) in ${grp.label}?`,
                              run: async (): Promise<void> => {
                                const stopped = await bridge.mutateGroup("stop", grp.pids);
                                setStatusNote(`Stopped ${stopped} process(es).`);
                              },
                            })
                          }
                        >
                          {UI_STRINGS.desktop.stopBtn}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {activeTab === "admin" && (
                <div className="vg-stack-sm vg-mt-sm">
                  <p className="vg-muted-sm ui-selectable-text">
                    {adminSnap?.remediation_note || "Inspecting elevated processes and startup entries..."}
                  </p>
                  {(adminSnap?.startup || []).slice(0, 15).map((entry) => (
                    <div key={`${entry.source}-${entry.name}`} className="vg-row-divider">
                      <strong>{entry.name}</strong> ({entry.source})
                      <div className="vg-mono vg-muted-xs ui-selectable-text">{entry.command}</div>
                    </div>
                  ))}
                </div>
              )}

              {activeTab === "sandbox" && (
                <div className="vg-stack-sm vg-mt-sm">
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
                        title={UI_STRINGS.tooltips.launchSandbox}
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
                <div className="vg-stack-sm vg-mt-sm">
                  <p className="vg-muted-sm ui-selectable-text">
                    Watched Downloads folder: {extrasSnap?.downloads_dir || "Unavailable"} ({extrasSnap?.downloads_file_count ?? 0} files) | Quarantined items: {extrasSnap?.quarantine.length ?? 0}
                  </p>
                  <button
                    type="button"
                    data-testid="extras.undo_all"
                    title={UI_STRINGS.tooltips.undoAll}
                    onClick={(): void => {
                      void bridge.undoAll().then((cleared) => setStatusNote(`Cleared ${cleared} active rule(s).`));
                    }}
                  >
                    {UI_STRINGS.desktop.undoAllBtn}
                  </button>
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
        onClose={(): void => setPendingConfirm(null)}
      >
        <div className="vg-stack-sm">
          <p className="ui-selectable-text">{pendingConfirm?.label}</p>
          <button
            type="button"
            data-testid="confirm.proceed"
            className="ui-btn-danger"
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

      <MaskRevealDialog
        open={downloadsModalOpen}
        title={UI_STRINGS.downloadsHeading}
        closeLabel={UI_STRINGS.closeLabel}
        onClose={(): void => setDownloadsModalOpen(false)}
      >
        <div className="vg-stack-sm">
          <a
            data-testid="downloads.windows"
            href={NATIVE_DOWNLOAD_LINKS[0].href}
            target="_blank"
            rel="noreferrer"
            className="ui-btn vg-btn-link"
          >
            <span>{NATIVE_DOWNLOAD_LINKS[0].platform}</span>
            <span>{NATIVE_DOWNLOAD_LINKS[0].label}</span>
          </a>
          <a
            data-testid="downloads.macos"
            href={NATIVE_DOWNLOAD_LINKS[1].href}
            target="_blank"
            rel="noreferrer"
            className="ui-btn vg-btn-link"
          >
            <span>{NATIVE_DOWNLOAD_LINKS[1].platform}</span>
            <span>{NATIVE_DOWNLOAD_LINKS[1].label}</span>
          </a>
          <a
            data-testid="downloads.linux"
            href={NATIVE_DOWNLOAD_LINKS[2].href}
            target="_blank"
            rel="noreferrer"
            className="ui-btn vg-btn-link"
          >
            <span>{NATIVE_DOWNLOAD_LINKS[2].platform}</span>
            <span>{NATIVE_DOWNLOAD_LINKS[2].label}</span>
          </a>
          <a
            data-testid="downloads.android"
            href={NATIVE_DOWNLOAD_LINKS[3].href}
            target="_blank"
            rel="noreferrer"
            className="ui-btn vg-btn-link"
          >
            <span>{NATIVE_DOWNLOAD_LINKS[3].platform}</span>
            <span>{NATIVE_DOWNLOAD_LINKS[3].label}</span>
          </a>
        </div>
      </MaskRevealDialog>
    </div>
  );
}
