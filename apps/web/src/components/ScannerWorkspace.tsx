import React, { useMemo, useRef, useState } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileSearch,
  FolderOpen,
  Globe,
  HardDrive,
  Lock,
  Network,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  SlidersHorizontal,
  Upload,
} from "lucide-react";
import { SCAN_MODE_META, UI_STRINGS, defaultScanToolConfig } from "../strings";
import type {
  AppDiscoveryTier,
  ExternalToolAvailability,
  InstalledAppCandidate,
  PlatformCapability,
  ScanDepth,
  ScanReport,
  ScanToolConfig,
  SeverityKind,
  VerdictKind,
  VirusTotalReview,
} from "../types";
import { resolveVirusTotalTarget, virusTotalTargetLink, VT_FILE_UPLOAD_URL } from "../lib/virustotal";
import type { VirusTotalLocalTarget } from "../lib/virusTotalUpload";
import { InstalledProgramsPanel, type BatchProgressState } from "./InstalledProgramsPanel";
import { ExpandMorph, IconCrossfade, InfoGuideButton, MaskRevealDialog, MoreOptionsMenu } from "./MotionPrimitives";

export type CheckMode = "single" | "programs";

const SEVERITY_ORDER: Record<SeverityKind, number> = {
  malicious: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const TOOL_FIELD_MAP: Record<string, keyof Omit<ScanToolConfig, "depth"> | undefined> = {
  yara_x: "use_yara",
  binary_audit: "use_binary_audit",
  archive_unpack: "use_archive_unpack",
  secret_audit: "use_secret_audit",
  authenticode: "use_authenticode",
  defender_cli: "use_defender_cli",
  clamav_cli: "use_clamav_cli",
  circl_hashlookup: "use_circl_hashlookup",
  osv_dev: "use_osv_dev",
  virustotal: "use_virustotal",
};

function formatHumanBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) {
    return `${bytes} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[idx]}`;
}

interface VerdictVisuals {
  bg: string;
  fg: string;
  Icon: React.ComponentType<{ className?: string; "aria-hidden"?: boolean }>;
}

function verdictVisuals(verdict: VerdictKind): VerdictVisuals {
  switch (verdict) {
    case "known_malicious":
      return { bg: "var(--ui-danger-soft)", fg: "var(--ui-danger)", Icon: ShieldAlert };
    case "suspicious":
      return { bg: "var(--ui-warn-soft)", fg: "var(--ui-warn)", Icon: ShieldAlert };
    case "no_threats_found":
      return { bg: "var(--ui-success-soft)", fg: "var(--ui-success)", Icon: ShieldCheck };
    case "not_fully_checked":
      return { bg: "var(--ui-surface-2)", fg: "var(--ui-muted)", Icon: ShieldQuestion };
  }
}

function statusPillColors(status: string): { bg: string; fg: string } {
  switch (status) {
    case "flagged":
      return { bg: "var(--ui-danger-soft)", fg: "var(--ui-danger)" };
    case "warning":
      return { bg: "var(--ui-warn-soft)", fg: "var(--ui-warn)" };
    case "clean":
      return { bg: "var(--ui-success-soft)", fg: "var(--ui-success)" };
    default:
      return { bg: "var(--ui-surface-2)", fg: "var(--ui-muted)" };
  }
}

export function ScannerWorkspace({
  mode,
  checkMode,
  onChangeCheckMode,
  scanConfig,
  onChangeScanConfig,
  externalTools,
  dragging,
  scanning,
  report,
  lastScannedDiskPath,
  lastScannedUrl,
  omnibarValue,
  onChangeOmnibar,
  capabilities,
  installedApps,
  appTier,
  tierCounts,
  onChangeAppTier,
  programResults,
  programVtResults,
  scanningProgramPath,
  batchProgress,
  vtApiKey,
  onChangeVtApiKey,
  vtReview,
  vtChecking,
  vtLocal,
  vtDirectUpload,
  vtUploading,
  vtUploadedUrl,
  onVtUpload,
  pulseProps,
  onDropFiles,
  onDragStateChange,
  onPickSingleFile,
  onPickFolderFiles,
  onPickDesktopTarget,
  onSubmitOmnibar,
  onCheckVirusTotal,
  onSubmitVtUrl,
  onSaveVtApiKey,
  onOpenExternalUrl,
  onExportJson,
  onExportMd,
  onOpenDownloadsModal,
  onSendToSandbox,
  onSendToNetwork,
  onRefreshPrograms,
  onScanOneProgram,
  onScanProgramBatch,
  onCancelBatch,
  onSelectProgramDossier,
}: {
  mode: "browser" | "desktop";
  checkMode: CheckMode;
  onChangeCheckMode: (next: CheckMode) => void;
  scanConfig: ScanToolConfig;
  onChangeScanConfig: (next: ScanToolConfig) => void;
  externalTools: ExternalToolAvailability[];
  dragging: boolean;
  scanning: boolean;
  report: ScanReport | null;
  lastScannedDiskPath: string | null;
  lastScannedUrl: string | null;
  omnibarValue: string;
  onChangeOmnibar: (val: string) => void;
  capabilities: PlatformCapability[];
  installedApps: InstalledAppCandidate[];
  appTier: AppDiscoveryTier;
  tierCounts: Record<AppDiscoveryTier, number>;
  onChangeAppTier: (next: AppDiscoveryTier) => void;
  programResults: Record<string, ScanReport>;
  programVtResults: Record<string, VirusTotalReview>;
  scanningProgramPath: string | null;
  batchProgress: BatchProgressState | null;
  vtApiKey: string;
  onChangeVtApiKey: (val: string) => void;
  vtReview: VirusTotalReview | null;
  vtChecking: boolean;
  vtLocal: VirusTotalLocalTarget | null;
  vtDirectUpload: boolean;
  vtUploading: boolean;
  vtUploadedUrl: string | null;
  onVtUpload: (downloadZip: boolean) => Promise<void>;
  pulseProps: { "data-pulse": string; className: string };
  onDropFiles: (items: DataTransferItemList) => Promise<void>;
  onDragStateChange: (active: boolean) => void;
  onPickSingleFile: (file: File) => Promise<void>;
  onPickFolderFiles: (folderName: string, files: File[]) => Promise<void>;
  onPickDesktopTarget: () => Promise<void>;
  onSubmitOmnibar: () => Promise<void>;
  onCheckVirusTotal: () => Promise<void>;
  onSubmitVtUrl: () => Promise<void>;
  onSaveVtApiKey: () => Promise<void>;
  onOpenExternalUrl: (url: string) => void;
  onExportJson: (rep: ScanReport) => void;
  onExportMd: (rep: ScanReport) => void;
  onOpenDownloadsModal: () => void;
  onSendToSandbox: (exePath: string, appName: string) => void;
  onSendToNetwork: (exePath: string) => void;
  onRefreshPrograms: () => void;
  onScanOneProgram: (app: InstalledAppCandidate) => Promise<void>;
  onScanProgramBatch: (apps: InstalledAppCandidate[], useVt: boolean) => Promise<void>;
  onCancelBatch: () => void;
  onSelectProgramDossier: (rep: ScanReport, exePath: string) => void;
}): React.ReactElement {
  const [detailsOpen, setDetailsOpen] = useState<boolean>(false);
  const [capsOpen, setCapsOpen] = useState<boolean>(false);
  const [toolsOpen, setToolsOpen] = useState<boolean>(false);
  const [copiedHash, setCopiedHash] = useState<boolean>(false);
  const [uploadTarget, setUploadTarget] = useState<VirusTotalLocalTarget | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  const sortedFindings = useMemo(() => {
    if (!report) {
      return [];
    }
    return [...report.findings].sort(
      (a, b) => (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99),
    );
  }, [report]);

  const vtTarget = report ? resolveVirusTotalTarget(report, lastScannedUrl) : null;
  const vtLinkUrl = vtTarget ? virusTotalTargetLink(vtTarget) : null;
  const showUpload = vtLocal !== null && uploadTarget === vtLocal;

  const handleCopySha = (): void => {
    if (!report?.sha256) {
      return;
    }
    void navigator.clipboard?.writeText(report.sha256).then(() => {
      setCopiedHash(true);
      window.setTimeout(() => setCopiedHash(false), 1600);
    });
  };

  const selectDepth = (depth: ScanDepth): void => {
    if (depth === "custom") {
      onChangeScanConfig({ ...scanConfig, depth: "custom" });
      setToolsOpen(true);
    } else {
      onChangeScanConfig(defaultScanToolConfig(depth));
    }
  };

  const toggleTool = (toolId: string): void => {
    const key = TOOL_FIELD_MAP[toolId];
    if (!key) {
      return;
    }
    onChangeScanConfig({
      ...scanConfig,
      depth: "custom",
      [key]: !scanConfig[key],
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--ui-border)] pb-4">
        <div
          className="inline-flex rounded-xl bg-[var(--ui-surface-2)] p-1"
          role="tablist"
          aria-label="Scanner modes"
        >
          <button
            type="button"
            data-testid="check.mode_single"
            role="tab"
            aria-selected={checkMode === "single"}
            title={UI_STRINGS.tooltips.checkModeSingle}
            onClick={(): void => onChangeCheckMode("single")}
            className={
              checkMode === "single"
                ? "ui-btn-primary rounded-lg border-0 shadow-xs"
                : "border-0 text-[var(--ui-muted)]"
            }
          >
            <FileSearch className="h-4 w-4" aria-hidden="true" />
            <span>{UI_STRINGS.checkModes.single}</span>
          </button>
          <button
            type="button"
            data-testid="check.mode_programs"
            role="tab"
            aria-selected={checkMode === "programs"}
            title={UI_STRINGS.tooltips.checkModePrograms}
            onClick={(): void => onChangeCheckMode("programs")}
            className={
              checkMode === "programs"
                ? "ui-btn-primary rounded-lg border-0 shadow-xs"
                : "border-0 text-[var(--ui-muted)]"
            }
          >
            <HardDrive className="h-4 w-4" aria-hidden="true" />
            <span>
              {mode === "desktop"
                ? `${UI_STRINGS.checkModes.programs} (${installedApps.length})`
                : UI_STRINGS.checkModes.programs}
            </span>
          </button>
        </div>

        <button
          type="button"
          data-testid="scan.caps_toggle"
          aria-expanded={capsOpen}
          data-frequency="frequent"
          title={UI_STRINGS.tooltips.moreToggle}
          onClick={(): void => setCapsOpen((prev) => !prev)}
        >
          {UI_STRINGS.moreOptionsLabel}
        </button>
      </div>

      <ExpandMorph open={capsOpen}>
        <div className="grid gap-2 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-3 text-xs sm:grid-cols-2">
          {capabilities.map((cap) => (
            <div key={cap.feature} className="space-y-1">
              <div className="flex items-center justify-between gap-2">
                <strong className="font-medium text-[var(--ui-text)]">{cap.feature}</strong>
                <span
                  className="rounded-md px-2 py-0.5 font-semibold"
                  style={{
                    backgroundColor: cap.level === "full" ? "var(--ui-success-soft)" : "var(--ui-surface-2)",
                    color: cap.level === "full" ? "var(--ui-success)" : "var(--ui-muted)",
                  }}
                >
                  {cap.level === "full" ? "Supported" : cap.level === "partial" ? "Limited" : "Desktop only"}
                </span>
              </div>
              <p className="m-0 text-[var(--ui-muted)] ui-selectable-text">{cap.reason}</p>
            </div>
          ))}
        </div>
      </ExpandMorph>

      {checkMode === "programs" ? (
        mode === "browser" ? (
          <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-8 text-center">
            <HardDrive className="mx-auto mb-3 h-10 w-10 text-[var(--ui-muted)]" aria-hidden="true" />
            <h2 className="m-0 text-lg font-semibold">{UI_STRINGS.impossibleTitle}</h2>
            <p className="mx-auto mt-2 max-w-lg text-sm text-[var(--ui-muted)] ui-selectable-text">
              {UI_STRINGS.impossibleBody}
            </p>
            <div className="mt-5">
              <button
                type="button"
                data-testid="programs.open_downloads"
                className="ui-btn-primary"
                title={UI_STRINGS.tooltips.downloadsOpen}
                onClick={onOpenDownloadsModal}
              >
                <Download className="h-4 w-4" aria-hidden="true" />
                <span>{UI_STRINGS.downloadBtnLabel}</span>
              </button>
            </div>
          </div>
        ) : (
          <InstalledProgramsPanel
            installedApps={installedApps}
            appTier={appTier}
            tierCounts={tierCounts}
            onChangeAppTier={onChangeAppTier}
            resultsByPath={programResults}
            vtResultsByPath={programVtResults}
            scanningPath={scanningProgramPath}
            batchProgress={batchProgress}
            onRefresh={onRefreshPrograms}
            onScanOne={onScanOneProgram}
            onScanBatch={onScanProgramBatch}
            onCancelBatch={onCancelBatch}
            onOpenDossier={onSelectProgramDossier}
            onOpenExternalUrl={onOpenExternalUrl}
            onRunSandbox={onSendToSandbox}
            onBlockNetwork={onSendToNetwork}
          />
        )
      ) : (
        <div className="space-y-6">
          <InfoGuideButton guide={UI_STRINGS.pageGuides.checkSingle} id="check.info_toggle" />

          <div
            data-testid="scan.dropzone"
            data-dragging={dragging ? "true" : "false"}
            onDragOver={(ev: React.DragEvent<HTMLDivElement>): void => {
              ev.preventDefault();
              onDragStateChange(true);
            }}
            onDragLeave={(): void => onDragStateChange(false)}
            onDrop={(ev: React.DragEvent<HTMLDivElement>): void => {
              ev.preventDefault();
              onDragStateChange(false);
              void onDropFiles(ev.dataTransfer.items);
            }}
            className="rounded-2xl border border-dashed transition-colors"
            style={{
              borderColor: dragging ? "var(--ui-accent)" : "var(--ui-border)",
              backgroundColor: dragging ? "var(--ui-accent-soft)" : "var(--ui-surface)",
            }}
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
                  void onPickSingleFile(picked);
                }
              }}
            />
            <input
              ref={folderInputRef}
              type="file"
              className="ui-file-input"
              data-testid="scan.folder_input"
              aria-label={UI_STRINGS.browseFolderLabel}
              // eslint-disable-next-line @typescript-eslint/ban-ts-comment
              // @ts-ignore webkitdirectory is supported in Chromium/Firefox/Safari
              webkitdirectory=""
              multiple
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => {
                const files = Array.from(ev.target.files || []);
                if (files.length > 0) {
                  const root = files[0].webkitRelativePath.split("/")[0] || "selected-folder";
                  void onPickFolderFiles(root, files);
                }
              }}
            />

            <div className="flex flex-col items-center justify-center px-6 py-8 text-center">
              <div
                className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl"
                style={{ backgroundColor: "var(--ui-accent-soft)", color: "var(--ui-accent)" }}
              >
                <Upload className="h-6 w-6" aria-hidden="true" />
              </div>
              <h2 className="m-0 text-base font-semibold">
                {scanning ? UI_STRINGS.scanningLabel : UI_STRINGS.dropzoneTitle}
              </h2>
              <p className="mt-1 max-w-xl text-xs text-[var(--ui-muted)] ui-selectable-text">
                {UI_STRINGS.dropzoneHint}
              </p>

              <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
                <button
                  type="button"
                  data-testid="scan.browse_btn"
                  disabled={scanning}
                  title={UI_STRINGS.tooltips.browseFile}
                  className="ui-btn-primary"
                  onClick={(): void => {
                    if (mode === "desktop") {
                      void onPickDesktopTarget();
                    } else {
                      fileInputRef.current?.click();
                    }
                  }}
                >
                  <FileSearch className="h-4 w-4" aria-hidden="true" />
                  <span>{UI_STRINGS.browseFileLabel}</span>
                </button>
                <button
                  type="button"
                  data-testid="scan.folder_btn"
                  disabled={scanning}
                  title={UI_STRINGS.tooltips.browseFolder}
                  onClick={(): void => folderInputRef.current?.click()}
                >
                  <FolderOpen className="h-4 w-4" aria-hidden="true" />
                  <span>{UI_STRINGS.browseFolderLabel}</span>
                </button>
              </div>
            </div>

            <form
              onSubmit={(ev: React.FormEvent<HTMLFormElement>): void => {
                ev.preventDefault();
                void onSubmitOmnibar();
              }}
              className="flex flex-wrap items-center gap-2 rounded-b-2xl border-t border-[var(--ui-border)] bg-[var(--ui-surface-2)]/60 p-3"
            >
              <Globe className="ml-2 h-4 w-4 shrink-0 text-[var(--ui-muted)]" aria-hidden="true" />
              <input
                id="scan.omnibar_input"
                data-testid="scan.omnibar_input"
                type="text"
                aria-label={UI_STRINGS.omnibarLabel}
                title={UI_STRINGS.tooltips.omnibarInput}
                placeholder={UI_STRINGS.omnibarPlaceholder}
                value={omnibarValue}
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeOmnibar(ev.target.value)}
                className="min-w-48 flex-1 border-0 bg-transparent px-2 text-sm focus:outline-none"
              />
              <button
                type="submit"
                data-testid="scan.omnibar_submit"
                className="ui-btn-primary"
                disabled={scanning || !omnibarValue.trim()}
                title={UI_STRINGS.tooltips.scanOmnibar}
              >
                <span>{scanning ? "Checking..." : UI_STRINGS.scanActionBtn}</span>
              </button>
            </form>
          </div>

          <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Scan thoroughness">
                <button
                  type="button"
                  data-testid="scan.depth_quick"
                  aria-pressed={scanConfig.depth === "quick"}
                  title={SCAN_MODE_META.quick.help}
                  onClick={(): void => selectDepth("quick")}
                  className={
                    scanConfig.depth === "quick"
                      ? "ui-btn-primary"
                      : "text-[var(--ui-muted)]"
                  }
                >
                  <span>{SCAN_MODE_META.quick.label}</span>
                </button>
                <button
                  type="button"
                  data-testid="scan.depth_medium"
                  aria-pressed={scanConfig.depth === "medium"}
                  title={SCAN_MODE_META.medium.help}
                  onClick={(): void => selectDepth("medium")}
                  className={
                    scanConfig.depth === "medium"
                      ? "ui-btn-primary"
                      : "text-[var(--ui-muted)]"
                  }
                >
                  <span>{SCAN_MODE_META.medium.label}</span>
                </button>
                <button
                  type="button"
                  data-testid="scan.depth_deep"
                  aria-pressed={scanConfig.depth === "deep"}
                  title={SCAN_MODE_META.deep.help}
                  onClick={(): void => selectDepth("deep")}
                  className={
                    scanConfig.depth === "deep"
                      ? "ui-btn-primary"
                      : "text-[var(--ui-muted)]"
                  }
                >
                  <span>{SCAN_MODE_META.deep.label}</span>
                </button>
                <button
                  type="button"
                  data-testid="scan.depth_custom"
                  aria-pressed={scanConfig.depth === "custom"}
                  title={SCAN_MODE_META.custom.help}
                  onClick={(): void => selectDepth("custom")}
                  className={
                    scanConfig.depth === "custom"
                      ? "ui-btn-primary"
                      : "text-[var(--ui-muted)]"
                  }
                >
                  <span>{SCAN_MODE_META.custom.label}</span>
                </button>
              </div>
              <button
                type="button"
                data-testid="scan.tools_toggle"
                aria-expanded={toolsOpen}
                title="Choose which individual antivirus engines and security checks run"
                onClick={(): void => setToolsOpen((prev) => !prev)}
              >
                <SlidersHorizontal className="h-4 w-4" aria-hidden="true" />
                <span>{toolsOpen ? "Hide tool list" : `Pick tools (${externalTools.length})`}</span>
              </button>
            </div>
            <p className="m-0 text-xs text-[var(--ui-muted)] ui-selectable-text">
              {SCAN_MODE_META[scanConfig.depth].help}
            </p>

            <ExpandMorph open={toolsOpen}>
              <div className="grid gap-2 border-t border-[var(--ui-border)] pt-3 sm:grid-cols-2">
                {externalTools.map((tool) => {
                  const fieldKey = TOOL_FIELD_MAP[tool.id];
                  const checked = fieldKey ? Boolean(scanConfig[fieldKey]) : true;
                  return (
                    <label
                      key={tool.id}
                      className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--ui-border)] p-3 text-xs"
                    >
                      <input
                        type="checkbox"
                        data-testid="scan.tool_checkbox"
                        checked={checked}
                        disabled={!tool.available}
                        aria-label={`Use ${tool.label}`}
                        title={`${tool.label}: ${tool.description}`}
                        onChange={(): void => toggleTool(tool.id)}
                        className="mt-0.5 h-5 w-5 shrink-0"
                      />
                      <div className="space-y-0.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <strong className="text-[var(--ui-text)]">{tool.label}</strong>
                          <span className="rounded-md bg-[var(--ui-surface-2)] px-1.5 py-0.5 text-xs text-[var(--ui-muted)]">
                            {tool.availability_note}
                          </span>
                        </div>
                        <div className="text-[var(--ui-muted)]">{tool.description}</div>
                      </div>
                    </label>
                  );
                })}
              </div>
            </ExpandMorph>
          </div>

          {report && (
            <section
              {...pulseProps}
              className={`${pulseProps.className} rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6 space-y-5`}
              aria-label="Scan result"
            >
              {(() => {
                const { bg, fg, Icon } = verdictVisuals(report.verdict);
                return (
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="flex items-start gap-3.5">
                      <div
                        className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl"
                        style={{ backgroundColor: bg, color: fg }}
                      >
                        <Icon className="h-6 w-6" aria-hidden={true} />
                      </div>
                      <div className="space-y-1">
                        <h2 className="m-0 text-lg font-semibold break-all">{report.target_name}</h2>
                        <div className="text-xs text-[var(--ui-muted)]">
                          File size: {formatHumanBytes(report.size_bytes)}
                        </div>
                      </div>
                    </div>

                    <span
                      data-testid="report.verdict"
                      className="rounded-lg px-3 py-1.5 text-sm font-semibold"
                      style={{ backgroundColor: bg, color: fg }}
                    >
                      {UI_STRINGS.verdicts[report.verdict]}
                    </span>
                  </div>
                );
              })()}

              <ul className="m-0 list-disc space-y-1 pl-5 text-sm">
                {report.reasons.map((reason) => (
                  <li key={reason} className="ui-selectable-text">
                    {reason}
                  </li>
                ))}
              </ul>

              {(report.tool_checks || []).length > 0 && (
                <div className="space-y-2">
                  <strong className="text-xs text-[var(--ui-muted)]">Checks Run</strong>
                  <div className="grid gap-2 sm:grid-cols-2">
                    {(report.tool_checks || []).map((tc) => {
                      const colors = statusPillColors(tc.status);
                      return (
                        <div
                          key={tc.id}
                          className="flex items-start justify-between gap-2 rounded-xl border border-[var(--ui-border)] p-3 text-xs"
                        >
                          <div className="space-y-0.5">
                            <div className="flex items-center gap-1.5 font-semibold text-[var(--ui-text)]">
                              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                              <span>{tc.label}</span>
                            </div>
                            <div className="text-[var(--ui-muted)] ui-selectable-text">{tc.summary}</div>
                          </div>
                          <span
                            className="shrink-0 rounded-md px-2 py-0.5 font-semibold"
                            style={{ backgroundColor: colors.bg, color: colors.fg }}
                          >
                            {tc.status === "clean"
                              ? "Passed"
                              : tc.status === "flagged"
                                ? "Flagged"
                                : tc.status === "warning"
                                  ? "Warning"
                                  : tc.status}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {report.build_files_detected.length > 0 && (
                <div
                  className="rounded-xl p-3 text-sm"
                  style={{ backgroundColor: "var(--ui-warn-soft)", color: "var(--ui-warn)" }}
                >
                  <strong>Setup or build scripts found:</strong>{" "}
                  <span className="ui-selectable-text">
                    If you plan to build this folder, open your terminal or app inside Safe Sandbox first.
                  </span>
                </div>
              )}

              <div
                data-testid="virustotal.section"
                className="space-y-3 rounded-xl border border-[var(--ui-border)] p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <strong className="text-sm">{UI_STRINGS.virustotal.heading}</strong>
                  <div className="flex flex-wrap items-center gap-2">
                    {vtLinkUrl && (
                      <>
                        <button
                          type="button"
                          data-testid="virustotal.report_link"
                          className="ui-btn-primary"
                          title={UI_STRINGS.tooltips.vtOpenReport}
                          onClick={(): void => onOpenExternalUrl(vtLinkUrl)}
                        >
                          <ExternalLink className="h-4 w-4" aria-hidden="true" />
                          <span>{UI_STRINGS.virustotal.openReportBtn}</span>
                        </button>
                        <button
                          type="button"
                          data-testid="virustotal.check_btn"
                          disabled={vtChecking}
                          title={UI_STRINGS.tooltips.vtCheckHash}
                          onClick={(): void => { void onCheckVirusTotal(); }}
                        >
                          <RefreshCw className="h-4 w-4" aria-hidden="true" />
                          <span>{vtChecking ? UI_STRINGS.virustotal.checkingLabel : UI_STRINGS.virustotal.checkHashBtn}</span>
                        </button>
                      </>
                    )}
                    {vtTarget?.kind === "url" && (
                      <button
                        type="button"
                        data-testid="virustotal.submit_url_btn"
                        disabled={vtChecking}
                        title={UI_STRINGS.tooltips.vtSubmitUrl}
                        onClick={(): void => {
                          void onSubmitVtUrl();
                        }}
                      >
                        <span>{UI_STRINGS.virustotal.submitUrlBtn}</span>
                      </button>
                    )}
                    {vtLocal && (
                      <button
                        type="button"
                        data-testid="virustotal.upload_btn"
                        title={UI_STRINGS.tooltips.vtUploadOpen}
                        disabled={vtUploading}
                        onClick={(): void => setUploadTarget(vtLocal)}
                      >
                        <Upload className="h-4 w-4" aria-hidden="true" />
                        <span>{vtUploading ? "Preparing submission..." : UI_STRINGS.virustotal.uploadBtn}</span>
                      </button>
                    )}
                  </div>
                </div>

                <p className="m-0 text-xs text-[var(--ui-muted)] ui-selectable-text">
                  {vtTarget?.kind === "url" ? UI_STRINGS.virustotal.urlInstructions
                    : vtTarget ? UI_STRINGS.virustotal.fileInstructions
                    : UI_STRINGS.virustotal.folderInstructions}
                </p>

                {vtUploadedUrl && (
                  <div role="status" className="flex flex-wrap items-center gap-2 text-sm">
                    <span>Submitted to VirusTotal. Results may take a few minutes.</span>
                    <button type="button" data-testid="virustotal.upload_report"
                      onClick={(): void => onOpenExternalUrl(vtUploadedUrl)}>
                      Open upload report
                    </button>
                  </div>
                )}

                <MaskRevealDialog
                  open={showUpload}
                  title="Share with VirusTotal"
                  closeLabel={UI_STRINGS.closeLabel}
                  closeTooltip={UI_STRINGS.tooltips.closeDialog}
                  onClose={(): void => setUploadTarget(null)}
                >
                  <div className="space-y-3 text-sm">
                    <p className="m-0 break-words"><strong>{vtLocal?.name}</strong></p>
                    <p className="m-0">VirusTotal may share submitted files with security researchers and partners. Do not upload private or sensitive files.</p>
                    {vtLocal?.kind === "folder" && (
                      <p className="m-0">The ZIP includes the {vtLocal.entries.length} file(s) included in this local check. Review the ZIP before sharing it if you are unsure.</p>
                    )}
                    {vtLocal?.kind === "folder_on_disk" && (
                      <p className="m-0">VirusTotal accepts files, not folders. Use <strong>Pick a folder</strong> to prepare a ZIP of the scanned files (up to 8 MiB), or make your own ZIP and select it on VirusTotal.</p>
                    )}
                    <p className="m-0">{vtDirectUpload ? "Only Upload now sends bytes from VibeGuard."
                      : "VibeGuard does not send file bytes in this mode. Select the file or ZIP on the VirusTotal website to submit it."}</p>
                    <div className="flex flex-wrap gap-2">
                      {vtDirectUpload && (
                        <button type="button" className="ui-btn-danger" data-testid="virustotal.upload_confirm"
                          onClick={(): void => { setUploadTarget(null); void onVtUpload(false); }}>
                          Upload now
                        </button>
                      )}
                      {vtLocal?.kind === "folder" && (
                        <button type="button" data-testid="virustotal.download_zip" disabled={vtUploading}
                          onClick={(): void => { void onVtUpload(true); }}>
                          Download ZIP
                        </button>
                      )}
                      <button type="button" data-testid="virustotal.upload_website"
                        onClick={(): void => { onOpenExternalUrl(VT_FILE_UPLOAD_URL); }}>
                        Open VirusTotal upload page
                      </button>
                    </div>
                  </div>
                </MaskRevealDialog>

                {vtReview && (
                  <div
                    data-testid="virustotal.result"
                    className="space-y-1.5 rounded-lg bg-[var(--ui-surface-2)] p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <strong className="ui-selectable-text">{vtReview.summary}</strong>
                      {vtReview.status === "ok" && (
                        <span
                          className="rounded-md px-2 py-0.5 font-semibold"
                          style={{
                            backgroundColor:
                              vtReview.malicious_count > 0
                                ? "var(--ui-danger-soft)"
                                : vtReview.suspicious_count > 0
                                  ? "var(--ui-warn-soft)"
                                  : "var(--ui-success-soft)",
                            color:
                              vtReview.malicious_count > 0
                                ? "var(--ui-danger)"
                                : vtReview.suspicious_count > 0
                                  ? "var(--ui-warn)"
                                  : "var(--ui-success)",
                          }}
                        >
                          {vtReview.malicious_count} malicious / {vtReview.suspicious_count} suspicious
                        </span>
                      )}
                    </div>
                    {vtReview.flagged_vendors.length > 0 && (
                      <div className="text-[var(--ui-danger)] ui-selectable-text">
                        Flagged by: {vtReview.flagged_vendors.join(", ")}
                      </div>
                    )}
                  </div>
                )}

                <MoreOptionsMenu
                  label={UI_STRINGS.virustotal.keyLabel}
                  tooltip="Configure optional VirusTotal API v3 key so inline vendor scores fetch automatically"
                >
                  <div className="mt-2 flex flex-wrap gap-2">
                    <input
                      id="vt.api_key_input"
                      data-testid="vt.api_key_input"
                      type="password"
                      aria-label={UI_STRINGS.virustotal.keyLabel}
                      title={UI_STRINGS.tooltips.vtApiInput}
                      placeholder={UI_STRINGS.virustotal.keyPlaceholder}
                      value={vtApiKey}
                      onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                        onChangeVtApiKey(ev.target.value)
                      }
                      className="min-w-48 flex-1"
                    />
                    <button
                      type="button"
                      data-testid="vt.save_key_btn"
                      title={UI_STRINGS.tooltips.vtSaveKey}
                      onClick={(): void => {
                        void onSaveVtApiKey();
                      }}
                    >
                      <span>{UI_STRINGS.virustotal.saveKeyBtn}</span>
                    </button>
                  </div>
                </MoreOptionsMenu>
              </div>

              <div className="flex flex-wrap items-center gap-2 border-t border-[var(--ui-border)] pt-4">
                {mode === "desktop" && lastScannedDiskPath && (
                  <>
                    <button
                      type="button"
                      data-testid="report.sandbox_btn"
                      className="ui-btn-primary"
                      title={UI_STRINGS.tooltips.quickSandbox}
                      onClick={(): void => onSendToSandbox(lastScannedDiskPath, report.target_name)}
                    >
                      <Lock className="h-4 w-4" aria-hidden="true" />
                      <span>Open in Sandbox</span>
                    </button>
                    <button
                      type="button"
                      data-testid="report.block_net_btn"
                      title={UI_STRINGS.tooltips.quickBlockNet}
                      onClick={(): void => onSendToNetwork(lastScannedDiskPath)}
                    >
                      <Network className="h-4 w-4" aria-hidden="true" />
                      <span>Block Internet</span>
                    </button>
                  </>
                )}

                <button
                  type="button"
                  data-testid="report.export_md"
                  title={UI_STRINGS.tooltips.exportMd}
                  onClick={(): void => onExportMd(report)}
                >
                  <Download className="h-4 w-4" aria-hidden="true" />
                  <span>{UI_STRINGS.exportMdLabel}</span>
                </button>
                <button
                  type="button"
                  data-testid="report.toggle_details"
                  title={UI_STRINGS.tooltips.toggleDetails}
                  onClick={(): void => setDetailsOpen((prev) => !prev)}
                >
                  <span>
                    {detailsOpen
                      ? "Hide technical details"
                      : "Technical details (for experts)"}
                  </span>
                </button>
              </div>

              <ExpandMorph open={detailsOpen}>
                <div className="space-y-4 border-t border-[var(--ui-border)] pt-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[var(--ui-surface-2)] px-3 py-2 text-xs">
                    <div className="space-y-1">
                      <div className="vg-mono ui-selectable-text">
                        Format: {report.detected_type} | Bytes: {report.size_bytes.toLocaleString()} | Entropy: {report.entropy.toFixed(2)}
                      </div>
                      <div className="vg-mono ui-selectable-text">SHA-256: {report.sha256}</div>
                      <div className="vg-mono text-[var(--ui-muted)] ui-selectable-text">
                        BLAKE3: {report.blake3}
                      </div>
                      {report.origin_hint && (
                        <div className="vg-mono text-[var(--ui-muted)] ui-selectable-text">
                          Location / Origin: {report.origin_hint}
                        </div>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        data-testid="report.copy_sha256"
                        title={UI_STRINGS.tooltips.copySha256}
                        onClick={handleCopySha}
                      >
                        <IconCrossfade
                          active={copiedHash}
                          whenActive={<Check className="h-4 w-4" aria-hidden="true" />}
                          whenIdle={<Copy className="h-4 w-4" aria-hidden="true" />}
                          label="Copy SHA-256 status"
                        />
                        <span>{copiedHash ? "Copied" : "Copy Fingerprint"}</span>
                      </button>
                      <button
                        type="button"
                        data-testid="report.export_json"
                        title={UI_STRINGS.tooltips.exportJson}
                        onClick={(): void => onExportJson(report)}
                      >
                        <Download className="h-4 w-4" aria-hidden="true" />
                        <span>{UI_STRINGS.exportJsonLabel}</span>
                      </button>
                    </div>
                  </div>

                  {report.android_info && (
                    <div className="rounded-xl bg-[var(--ui-surface-2)] p-3 text-xs ui-selectable-text">
                      <strong>Android Package Audit:</strong> Package{" "}
                      {report.android_info.package_name || "unknown"} | High-risk permissions:{" "}
                      {report.android_info.high_risk_permissions.join(", ") || "none"} | Trackers:{" "}
                      {report.android_info.trackers_detected.join(", ") || "none"}
                    </div>
                  )}

                  {sortedFindings.length > 0 && (
                    <div className="space-y-2">
                      <strong className="text-xs text-[var(--ui-muted)]">
                        Raw Rule Matches ({sortedFindings.length})
                      </strong>
                      {sortedFindings.map((finding, idx) => (
                        <div
                          key={`${finding.id}-${idx}`}
                          className="rounded-xl border border-[var(--ui-border)] px-3 py-2 text-xs"
                        >
                          <div className="font-semibold">
                            [{finding.severity}] {finding.title} ({finding.id})
                          </div>
                          <div className="mt-0.5 text-[var(--ui-muted)] ui-selectable-text">
                            {finding.detail} ({finding.path})
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </ExpandMorph>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
