import React, { useMemo, useRef, useState } from "react";
import {
  Check,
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
  Trash2,
  Upload,
} from "lucide-react";
import { UI_STRINGS } from "../strings";
import type {
  InstalledAppCandidate,
  PlatformCapability,
  ScanReport,
  SeverityKind,
  VerdictKind,
  VirusTotalReview,
} from "../types";
import { buildVirusTotalFileUrl, buildVirusTotalUrlReportLink } from "../lib/virustotal";
import { InstalledProgramsPanel, type BatchProgressState } from "./InstalledProgramsPanel";
import { ExpandMorph, IconCrossfade, MoreOptionsMenu } from "./MotionPrimitives";

export type CheckMode = "single" | "programs";

const SEVERITY_ORDER: Record<SeverityKind, number> = {
  malicious: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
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

export function ScannerWorkspace({
  mode,
  checkMode,
  onChangeCheckMode,
  dragging,
  scanning,
  report,
  lastScannedDiskPath,
  lastScannedUrl,
  omnibarValue,
  onChangeOmnibar,
  capabilities,
  installedApps,
  programResults,
  programVtResults,
  scanningProgramPath,
  batchProgress,
  vtApiKey,
  onChangeVtApiKey,
  vtReview,
  vtChecking,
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
  onQuarantineReport,
  onRefreshPrograms,
  onScanOneProgram,
  onScanProgramBatch,
  onCancelBatch,
  onSelectProgramDossier,
}: {
  mode: "browser" | "desktop";
  checkMode: CheckMode;
  onChangeCheckMode: (next: CheckMode) => void;
  dragging: boolean;
  scanning: boolean;
  report: ScanReport | null;
  lastScannedDiskPath: string | null;
  lastScannedUrl: string | null;
  omnibarValue: string;
  onChangeOmnibar: (val: string) => void;
  capabilities: PlatformCapability[];
  installedApps: InstalledAppCandidate[];
  programResults: Record<string, ScanReport>;
  programVtResults: Record<string, VirusTotalReview>;
  scanningProgramPath: string | null;
  batchProgress: BatchProgressState | null;
  vtApiKey: string;
  onChangeVtApiKey: (val: string) => void;
  vtReview: VirusTotalReview | null;
  vtChecking: boolean;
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
  onQuarantineReport: (exePath: string, reason: string) => void;
  onRefreshPrograms: () => void;
  onScanOneProgram: (app: InstalledAppCandidate) => Promise<void>;
  onScanProgramBatch: (apps: InstalledAppCandidate[], useVt: boolean) => Promise<void>;
  onCancelBatch: () => void;
  onSelectProgramDossier: (rep: ScanReport, exePath: string) => void;
}): React.ReactElement {
  const [detailsOpen, setDetailsOpen] = useState<boolean>(true);
  const [capsOpen, setCapsOpen] = useState<boolean>(false);
  const [copiedHash, setCopiedHash] = useState<boolean>(false);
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

  const vtLinkUrl = useMemo(() => {
    if (!report) {
      return "https://www.virustotal.com/gui/";
    }
    if (lastScannedUrl || report.detected_type === "web_url") {
      return buildVirusTotalUrlReportLink(lastScannedUrl || report.target_name);
    }
    return buildVirusTotalFileUrl(report.sha256);
  }, [report, lastScannedUrl]);

  const handleCopySha = (): void => {
    if (!report?.sha256) {
      return;
    }
    void navigator.clipboard?.writeText(report.sha256).then(() => {
      setCopiedHash(true);
      window.setTimeout(() => setCopiedHash(false), 1600);
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--ui-border)] pb-4">
        <div className="inline-flex rounded-xl bg-[var(--ui-surface-2)] p-1" role="tablist" aria-label="Scanner modes">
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
                  {cap.level}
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
          <p className="m-0 text-sm text-[var(--ui-muted)] ui-selectable-text">
            {UI_STRINGS.pageGuides.checkSingle}
          </p>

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
              className="flex flex-wrap items-center gap-2 border-t border-[var(--ui-border)] bg-[var(--ui-surface-2)]/60 p-3 rounded-b-2xl"
            >
              <Globe className="ml-2 h-4 w-4 shrink-0 text-[var(--ui-muted)]" aria-hidden="true" />
              <input
                id="scan.omnibar_input"
                data-testid="scan.omnibar_input"
                type="text"
                aria-label={UI_STRINGS.omnibarLabel}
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
                <span>{scanning ? "Scanning..." : UI_STRINGS.scanActionBtn}</span>
              </button>
            </form>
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
                        <div className="vg-mono text-xs text-[var(--ui-muted)]">
                          {report.detected_type} | {formatHumanBytes(report.size_bytes)} ({report.size_bytes.toLocaleString()} B) | entropy {report.entropy.toFixed(2)}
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

              {report.origin_hint && (
                <div className="vg-mono rounded-lg bg-[var(--ui-surface-2)] px-3 py-2 text-xs text-[var(--ui-muted)] ui-selectable-text">
                  Source / Path: {report.origin_hint}
                </div>
              )}

              <ul className="m-0 list-disc space-y-1 pl-5 text-sm">
                {report.reasons.map((reason) => (
                  <li key={reason} className="ui-selectable-text">
                    {reason}
                  </li>
                ))}
              </ul>

              {report.build_files_detected.length > 0 && (
                <div
                  className="rounded-xl p-3 text-sm"
                  style={{ backgroundColor: "var(--ui-warn-soft)", color: "var(--ui-warn)" }}
                >
                  <strong>Build scripts detected:</strong>{" "}
                  <span className="ui-selectable-text">
                    {report.build_files_detected.join(", ")}. Run builds strictly inside the Sandboxes tab.
                  </span>
                </div>
              )}

              <div className="flex flex-wrap items-center gap-2 border-t border-[var(--ui-border)] pt-4">
                <button
                  type="button"
                  data-testid="report.toggle_details"
                  title={UI_STRINGS.tooltips.toggleDetails}
                  onClick={(): void => setDetailsOpen((prev) => !prev)}
                >
                  <span>{detailsOpen ? "Hide technical details" : "Show technical details"}</span>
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
                <button
                  type="button"
                  data-testid="report.export_md"
                  title={UI_STRINGS.tooltips.exportMd}
                  onClick={(): void => onExportMd(report)}
                >
                  <Download className="h-4 w-4" aria-hidden="true" />
                  <span>{UI_STRINGS.exportMdLabel}</span>
                </button>

                {mode === "desktop" && lastScannedDiskPath && (
                  <>
                    <button
                      type="button"
                      data-testid="report.sandbox_btn"
                      title={UI_STRINGS.tooltips.quickSandbox}
                      onClick={(): void => onSendToSandbox(lastScannedDiskPath, report.target_name)}
                    >
                      <Lock className="h-4 w-4" aria-hidden="true" />
                      <span>Run in Sandbox</span>
                    </button>
                    <button
                      type="button"
                      data-testid="report.block_net_btn"
                      title={UI_STRINGS.tooltips.quickBlockNet}
                      onClick={(): void => onSendToNetwork(lastScannedDiskPath)}
                    >
                      <Network className="h-4 w-4" aria-hidden="true" />
                      <span>Block Network</span>
                    </button>
                    <button
                      type="button"
                      data-testid="report.quarantine_btn"
                      className="ui-btn-danger"
                      title={UI_STRINGS.tooltips.quickQuarantine}
                      onClick={(): void =>
                        onQuarantineReport(
                          lastScannedDiskPath,
                          report.reasons[0] || "Manual quarantine",
                        )
                      }
                    >
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
                      <span>Quarantine</span>
                    </button>
                  </>
                )}
              </div>

              <ExpandMorph open={detailsOpen}>
                <div className="space-y-4 border-t border-[var(--ui-border)] pt-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[var(--ui-surface-2)] px-3 py-2 text-xs">
                    <div className="space-y-1">
                      <div className="vg-mono ui-selectable-text">SHA-256: {report.sha256}</div>
                      <div className="vg-mono text-[var(--ui-muted)] ui-selectable-text">BLAKE3: {report.blake3}</div>
                    </div>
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
                      <span>{copiedHash ? "Copied" : "Copy SHA-256"}</span>
                    </button>
                  </div>

                  <div
                    data-testid="virustotal.section"
                    className="space-y-3 rounded-xl border border-[var(--ui-border)] p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <strong>{UI_STRINGS.virustotal.heading}</strong>
                      <div className="flex flex-wrap items-center gap-2">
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
                          onClick={(): void => {
                            void onCheckVirusTotal();
                          }}
                        >
                          <RefreshCw className="h-4 w-4" aria-hidden="true" />
                          <span>
                            {vtChecking
                              ? UI_STRINGS.virustotal.checkingLabel
                              : UI_STRINGS.virustotal.checkHashBtn}
                          </span>
                        </button>
                        {(lastScannedUrl || report.detected_type === "web_url") && (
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
                      </div>
                    </div>

                    <p className="m-0 text-xs text-[var(--ui-muted)] ui-selectable-text">
                      {lastScannedUrl || report.detected_type === "web_url"
                        ? UI_STRINGS.virustotal.urlInstructions
                        : UI_STRINGS.virustotal.fileInstructions}
                    </p>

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
                        <div className="text-[var(--ui-muted)] ui-selectable-text">{vtReview.instructions}</div>
                        {vtReview.status === "not_found" && (
                          <div className="pt-1">
                            <button
                              type="button"
                              data-testid="virustotal.upload_btn"
                              title={UI_STRINGS.tooltips.vtUploadOpen}
                              onClick={(): void => onOpenExternalUrl(vtReview.upload_url)}
                            >
                              <ExternalLink className="h-4 w-4" aria-hidden="true" />
                              <span>{UI_STRINGS.virustotal.uploadBtn}</span>
                            </button>
                          </div>
                        )}
                      </div>
                    )}

                    <MoreOptionsMenu
                      label={UI_STRINGS.virustotal.keyLabel}
                      tooltip="Configure optional VirusTotal API v3 key for automatic inline lookups"
                    >
                      <div className="mt-2 flex flex-wrap gap-2">
                        <input
                          id="vt.api_key_input"
                          data-testid="vt.api_key_input"
                          type="password"
                          aria-label={UI_STRINGS.virustotal.keyLabel}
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

                  {report.android_info && (
                    <div className="rounded-xl bg-[var(--ui-surface-2)] p-3 text-xs ui-selectable-text">
                      <strong>Android Package Audit:</strong> Package{" "}
                      {report.android_info.package_name || "unknown"} | High-risk permissions:{" "}
                      {report.android_info.high_risk_permissions.join(", ") || "none"} | Trackers:{" "}
                      {report.android_info.trackers_detected.join(", ") || "none"} | Dynamic loading:{" "}
                      {report.android_info.dynamic_code_loading.join(", ") || "none"}
                    </div>
                  )}

                  {sortedFindings.length > 0 && (
                    <div className="space-y-2">
                      <strong className="text-xs text-[var(--ui-muted)]">Detailed Findings ({sortedFindings.length})</strong>
                      {sortedFindings.map((finding, idx) => (
                        <div
                          key={`${finding.id}-${idx}`}
                          className="rounded-xl border border-[var(--ui-border)] px-3 py-2 text-xs"
                        >
                          <div className="font-semibold">
                            [{finding.severity}] {finding.title}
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
