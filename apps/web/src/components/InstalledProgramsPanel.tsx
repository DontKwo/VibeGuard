import React, { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Lock,
  Network,
  Play,
  RefreshCw,
  Search,
  Square,
} from "lucide-react";
import { buildVirusTotalFileUrl } from "../lib/virustotal";
import { UI_STRINGS } from "../strings";
import type {
  AppDiscoveryTier,
  InstalledAppCandidate,
  ScanReport,
  SeverityKind,
  VerdictKind,
  VirusTotalReview,
} from "../types";
import { AppTierSelect } from "./AppTierSelect";
import { ExpandMorph, InfoGuideButton } from "./MotionPrimitives";

export type ProgramTierKey = VerdictKind | "unscanned";

export interface BatchProgressState {
  done: number;
  total: number;
  active: boolean;
  currentName: string;
}

const VERDICT_RANK: Record<ProgramTierKey, number> = {
  known_malicious: 0,
  suspicious: 1,
  not_fully_checked: 2,
  no_threats_found: 3,
  unscanned: 4,
};

const SEVERITY_WEIGHT: Record<SeverityKind, number> = {
  malicious: 1000,
  high: 100,
  medium: 10,
  low: 2,
  info: 0,
};

function reportSeverityScore(report: ScanReport | undefined): number {
  if (!report) {
    return -1;
  }
  return report.findings.reduce((acc, item) => acc + (SEVERITY_WEIGHT[item.severity] ?? 0), 0);
}

function tierBadgeStyle(tier: ProgramTierKey): React.CSSProperties {
  switch (tier) {
    case "known_malicious":
      return { backgroundColor: "var(--ui-danger-soft)", color: "var(--ui-danger)" };
    case "suspicious":
      return { backgroundColor: "var(--ui-warn-soft)", color: "var(--ui-warn)" };
    case "no_threats_found":
      return { backgroundColor: "var(--ui-success-soft)", color: "var(--ui-success)" };
    case "not_fully_checked":
    case "unscanned":
      return { backgroundColor: "var(--ui-surface-2)", color: "var(--ui-muted)" };
  }
}

function tierLabel(tier: ProgramTierKey): string {
  if (tier === "unscanned") {
    return "Not scanned yet";
  }
  return UI_STRINGS.verdicts[tier];
}

function sortedFindingsFor(report: ScanReport | undefined): ScanReport["findings"] {
  if (!report) {
    return [];
  }
  return [...report.findings].sort((a, b) => (SEVERITY_WEIGHT[b.severity] ?? 0) - (SEVERITY_WEIGHT[a.severity] ?? 0));
}

export function sortProgramsBySeverity(
  apps: InstalledAppCandidate[],
  resultsByPath: Record<string, ScanReport>,
): InstalledAppCandidate[] {
  return [...apps].sort((a, b) => {
    const repA = resultsByPath[a.executable_path];
    const repB = resultsByPath[b.executable_path];
    const tierA: ProgramTierKey = repA ? repA.verdict : "unscanned";
    const tierB: ProgramTierKey = repB ? repB.verdict : "unscanned";
    if (VERDICT_RANK[tierA] !== VERDICT_RANK[tierB]) {
      return VERDICT_RANK[tierA] - VERDICT_RANK[tierB];
    }
    const scoreDiff = reportSeverityScore(repB) - reportSeverityScore(repA);
    if (scoreDiff !== 0) {
      return scoreDiff;
    }
    return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
  });
}

export function InstalledProgramsPanel({
  installedApps,
  appTier,
  tierCounts,
  onChangeAppTier,
  resultsByPath,
  vtResultsByPath,
  scanningPath,
  batchProgress,
  onRefresh,
  onScanOne,
  onScanBatch,
  onCancelBatch,
  onOpenDossier,
  onOpenExternalUrl,
  onRunSandbox,
  onBlockNetwork,
}: {
  installedApps: InstalledAppCandidate[];
  appTier: AppDiscoveryTier;
  tierCounts: Record<AppDiscoveryTier, number>;
  onChangeAppTier: (next: AppDiscoveryTier) => void;
  resultsByPath: Record<string, ScanReport>;
  vtResultsByPath: Record<string, VirusTotalReview>;
  scanningPath: string | null;
  batchProgress: BatchProgressState | null;
  onRefresh: () => void;
  onScanOne: (app: InstalledAppCandidate) => Promise<void>;
  onScanBatch: (apps: InstalledAppCandidate[], useVt: boolean) => Promise<void>;
  onCancelBatch: () => void;
  onOpenDossier: (report: ScanReport, exePath: string) => void;
  onOpenExternalUrl: (url: string) => void;
  onRunSandbox: (exePath: string, appName: string) => void;
  onBlockNetwork: (exePath: string) => void;
}): React.ReactElement {
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [tierFilter, setTierFilter] = useState<"all" | "threats" | "clean" | "unscanned">("all");
  const [groupedView, setGroupedView] = useState<boolean>(true);
  const [useVirusTotal, setUseVirusTotal] = useState<boolean>(true);
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(new Set());
  const [expandedRows, setExpandedRows] = useState<Record<string, boolean>>({});
  const [expandedGroups, setExpandedGroups] = useState<Record<ProgramTierKey, boolean>>({
    known_malicious: true,
    suspicious: true,
    not_fully_checked: true,
    no_threats_found: true,
    unscanned: true,
  });

  const filteredSorted = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const matching = installedApps.filter((app) => {
      const rep = resultsByPath[app.executable_path];
      if (q) {
        const hay = `${app.name} ${app.executable_path} ${app.source} ${app.resolved_via || ""}`.toLowerCase();
        if (!hay.includes(q)) {
          return false;
        }
      }
      if (tierFilter === "threats") {
        return rep?.verdict === "known_malicious" || rep?.verdict === "suspicious";
      }
      if (tierFilter === "clean") {
        return rep?.verdict === "no_threats_found";
      }
      if (tierFilter === "unscanned") {
        return !rep;
      }
      return true;
    });
    return sortProgramsBySeverity(matching, resultsByPath);
  }, [installedApps, resultsByPath, searchQuery, tierFilter]);

  const counts = useMemo(() => {
    const tally: Record<ProgramTierKey, number> = {
      known_malicious: 0,
      suspicious: 0,
      not_fully_checked: 0,
      no_threats_found: 0,
      unscanned: 0,
    };
    for (const app of installedApps) {
      const rep = resultsByPath[app.executable_path];
      const tier: ProgramTierKey = rep ? rep.verdict : "unscanned";
      tally[tier] += 1;
    }
    return tally;
  }, [installedApps, resultsByPath]);

  const clearSelection = (): void => {
    setSelectedPaths(new Set());
  };

  const selectAllVisible = (): void => {
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      for (const app of filteredSorted) {
        next.add(app.executable_path);
      }
      return next;
    });
  };

  const toggleOne = (exePath: string): void => {
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(exePath)) {
        next.delete(exePath);
      } else {
        next.add(exePath);
      }
      return next;
    });
  };

  const selectedApps = installedApps.filter((app) => selectedPaths.has(app.executable_path));
  const isBusy = Boolean(batchProgress?.active || scanningPath);

  const renderProgramRow = (app: InstalledAppCandidate): React.ReactElement => {
    const rep = resultsByPath[app.executable_path];
    const vt = vtResultsByPath[app.executable_path];
    const rowExpanded = Boolean(expandedRows[app.executable_path]);
    const isScanningThis = scanningPath === app.executable_path;
    const tier: ProgramTierKey = rep ? rep.verdict : "unscanned";
    const style = tierBadgeStyle(tier);
    const sortedFindings = sortedFindingsFor(rep);

    return (
      <div
        key={app.executable_path}
        className="border-t border-[var(--ui-border)] py-3 first:border-t-0"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-60 flex-1 items-start gap-2">
            <label className="vg-check-target" title={`Select ${app.name} for batch scan`}>
              <input
                type="checkbox"
                data-testid="programs.select_item"
                checked={selectedPaths.has(app.executable_path)}
                aria-label={`Select ${app.name}`}
                title={`Select ${app.name} for batch scanning`}
                onChange={(): void => toggleOne(app.executable_path)}
              />
            </label>
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <strong className="text-sm font-semibold">{app.name}</strong>
                <span className="rounded-md bg-[var(--ui-surface-2)] px-2 py-0.5 text-xs text-[var(--ui-muted)]">
                  {app.source}
                </span>
                <span className="rounded-md px-2 py-0.5 text-xs font-semibold" style={style}>
                  {isScanningThis ? "Scanning..." : tierLabel(tier)}
                </span>
                {vt && vt.status === "ok" && (
                  <span
                    className="rounded-md px-2 py-0.5 text-xs font-semibold"
                    style={{
                      backgroundColor: vt.malicious_count > 0 ? "var(--ui-danger-soft)" : "var(--ui-success-soft)",
                      color: vt.malicious_count > 0 ? "var(--ui-danger)" : "var(--ui-success)",
                    }}
                  >
                    VT: {vt.malicious_count} flagged
                  </span>
                )}
              </div>
              <div className="vg-mono text-xs text-[var(--ui-muted)] ui-selectable-text">
                {app.executable_path}
              </div>
              {app.resolved_via && (
                <div className="vg-mono text-xs text-[var(--ui-muted)] ui-selectable-text">
                  Resolved link: {app.resolved_via}
                </div>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {rep?.sha256 && (
              <button
                type="button"
                data-testid="programs.vt_link"
                title={UI_STRINGS.tooltips.vtOpenReport}
                onClick={(): void => onOpenExternalUrl(buildVirusTotalFileUrl(rep.sha256))}
              >
                <ExternalLink className="h-4 w-4" aria-hidden="true" />
                <span>VirusTotal</span>
              </button>
            )}
            <button
              type="button"
              data-testid="programs.scan_one"
              disabled={isBusy}
              title={UI_STRINGS.tooltips.programsScanOne}
              onClick={(): void => {
                void onScanOne(app);
              }}
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              <span>{isScanningThis ? "Scanning..." : "Scan"}</span>
            </button>
            {rep && (
              <button
                type="button"
                data-testid="programs.toggle_row"
                aria-expanded={rowExpanded}
                title={UI_STRINGS.tooltips.programsToggleRow}
                onClick={(): void =>
                  setExpandedRows((prev) => ({
                    ...prev,
                    [app.executable_path]: !prev[app.executable_path],
                  }))
                }
              >
                <span>{rowExpanded ? "Hide details" : "Details"}</span>
              </button>
            )}
          </div>
        </div>

        {rep && (
          <ExpandMorph open={rowExpanded}>
            <div className="mt-3 space-y-2 rounded-xl bg-[var(--ui-surface-2)] p-3 text-xs">
              <div className="vg-mono text-[var(--ui-muted)] ui-selectable-text">
                {rep.detected_type} | {rep.size_bytes.toLocaleString()} B | SHA-256: {rep.sha256}
              </div>
              <ul className="m-0 list-disc space-y-1 pl-4">
                {rep.reasons.map((reason) => (
                  <li key={reason} className="ui-selectable-text">
                    {reason}
                  </li>
                ))}
              </ul>
              {vt && (
                <div className="rounded-lg bg-[var(--ui-surface)] p-2 ui-selectable-text">
                  <strong>VirusTotal:</strong> {vt.summary}
                </div>
              )}
              {sortedFindings.slice(0, 6).map((f, idx) => (
                <div key={`${f.id}-${idx}`} className="ui-selectable-text">
                  <strong>[{f.severity}] {f.title}:</strong> {f.detail}
                </div>
              ))}
              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  data-testid="programs.open_dossier"
                  className="ui-btn-primary"
                  title={UI_STRINGS.tooltips.programsOpenDossier}
                  onClick={(): void => onOpenDossier(rep, app.executable_path)}
                >
                  Open full report
                </button>
                <button
                  type="button"
                  data-testid="programs.sandbox_btn"
                  title={UI_STRINGS.tooltips.quickSandbox}
                  onClick={(): void => onRunSandbox(app.executable_path, app.name)}
                >
                  <Lock className="h-4 w-4" aria-hidden="true" />
                  <span>Run in Sandbox</span>
                </button>
                <button
                  type="button"
                  data-testid="programs.block_net_btn"
                  title={UI_STRINGS.tooltips.quickBlockNet}
                  onClick={(): void => onBlockNetwork(app.executable_path)}
                >
                  <Network className="h-4 w-4" aria-hidden="true" />
                  <span>Block Network</span>
                </button>
              </div>
            </div>
          </ExpandMorph>
        )}
      </div>
    );
  };

  const tierOrder: ProgramTierKey[] = [
    "known_malicious",
    "suspicious",
    "not_fully_checked",
    "no_threats_found",
    "unscanned",
  ];

  return (
    <div className="space-y-4" data-testid="programs.panel">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <InfoGuideButton guide={UI_STRINGS.pageGuides.checkPrograms} id="programs.info_toggle" />
        <AppTierSelect
          tier={appTier}
          counts={tierCounts}
          onChangeTier={onChangeAppTier}
          id="programs.tier_select"
        />
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="rounded-lg px-2.5 py-1 font-semibold" style={tierBadgeStyle("known_malicious")}>
          Malicious: {counts.known_malicious}
        </span>
        <span className="rounded-lg px-2.5 py-1 font-semibold" style={tierBadgeStyle("suspicious")}>
          Suspicious: {counts.suspicious}
        </span>
        <span className="rounded-lg px-2.5 py-1 font-semibold" style={tierBadgeStyle("not_fully_checked")}>
          Partial: {counts.not_fully_checked}
        </span>
        <span className="rounded-lg px-2.5 py-1 font-semibold" style={tierBadgeStyle("no_threats_found")}>
          Clean: {counts.no_threats_found}
        </span>
        <span className="rounded-lg px-2.5 py-1 font-semibold" style={tierBadgeStyle("unscanned")}>
          Unscanned: {counts.unscanned}
        </span>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-56 flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
            aria-hidden="true"
          />
          <input
            id="programs.search"
            data-testid="programs.search"
            type="search"
            value={searchQuery}
            aria-label="Filter installed programs"
            title={UI_STRINGS.tooltips.programsSearch}
            placeholder="Search programs by name or location..."
            onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setSearchQuery(ev.target.value)}
            className="vg-search-input w-full"
          />
        </div>
        <select
          id="programs.filter"
          data-testid="programs.filter"
          aria-label="Filter by verdict"
          title={UI_STRINGS.tooltips.programsFilter}
          value={tierFilter}
          onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
            setTierFilter(ev.target.value as "all" | "threats" | "clean" | "unscanned")
          }
        >
          <option value="all">All ({installedApps.length})</option>
          <option value="threats">Malicious & Suspicious ({counts.known_malicious + counts.suspicious})</option>
          <option value="clean">No threats found ({counts.no_threats_found})</option>
          <option value="unscanned">Not scanned yet ({counts.unscanned})</option>
        </select>
        <button
          type="button"
          data-testid="programs.group_toggle"
          title={UI_STRINGS.tooltips.programsGroupToggle}
          onClick={(): void => setGroupedView((prev) => !prev)}
        >
          <span>{groupedView ? "Flat list" : "Group by severity"}</span>
        </button>
        <button
          type="button"
          data-testid="programs.refresh"
          disabled={isBusy}
          title={UI_STRINGS.tooltips.programsRefresh}
          onClick={onRefresh}
        >
          <RefreshCw className="h-4 w-4" aria-hidden="true" />
          <span>Refresh</span>
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-3">
        <button
          type="button"
          data-testid="programs.select_all"
          disabled={filteredSorted.length === 0}
          title={UI_STRINGS.tooltips.programsSelectAll}
          onClick={selectAllVisible}
        >
          <span>Select all ({filteredSorted.length})</span>
        </button>
        <button
          type="button"
          data-testid="programs.clear_selection"
          disabled={selectedPaths.size === 0}
          title={UI_STRINGS.tooltips.clearSelection}
          onClick={clearSelection}
        >
          <span>Clear selection ({selectedPaths.size})</span>
        </button>
        <button
          type="button"
          data-testid="programs.scan_selected"
          disabled={isBusy || selectedApps.length === 0}
          title={UI_STRINGS.tooltips.programsScanSelected}
          onClick={(): void => {
            void onScanBatch(selectedApps, useVirusTotal);
          }}
        >
          <span>Scan selected ({selectedApps.length})</span>
        </button>
        <button
          type="button"
          data-testid="programs.scan_all"
          className="ui-btn-primary"
          disabled={isBusy || filteredSorted.length === 0}
          title={UI_STRINGS.tooltips.programsScanAll}
          onClick={(): void => {
            void onScanBatch(filteredSorted, useVirusTotal);
          }}
        >
          <span>Scan all ({filteredSorted.length})</span>
        </button>

        <label
          className="ml-auto flex cursor-pointer items-center gap-2 text-xs text-[var(--ui-muted)]"
          title={UI_STRINGS.tooltips.programsVtToggle}
        >
          <input
            id="programs.use_vt"
            data-testid="programs.use_vt"
            type="checkbox"
            title={UI_STRINGS.tooltips.programsVtToggle}
            checked={useVirusTotal}
            onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setUseVirusTotal(ev.target.checked)}
            className="h-5 w-5"
          />
          <span>Also look up hashes on VirusTotal</span>
        </label>

        {batchProgress?.active && (
          <button
            type="button"
            data-testid="programs.cancel"
            className="ui-btn-danger"
            title={UI_STRINGS.tooltips.programsCancelScan}
            onClick={onCancelBatch}
          >
            <Square className="h-4 w-4" aria-hidden="true" />
            <span>Stop scan</span>
          </button>
        )}
      </div>

      {batchProgress && (
        <div className="space-y-2 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4 text-sm" role="status">
          <div className="flex items-center justify-between gap-2">
            <strong>
              {batchProgress.active
                ? `Scanning ${batchProgress.done} of ${batchProgress.total}: ${batchProgress.currentName}`
                : `Finished scanning ${batchProgress.done} program(s)`}
            </strong>
            <span className="vg-mono text-xs text-[var(--ui-muted)]">
              {batchProgress.total > 0 ? Math.round((batchProgress.done / batchProgress.total) * 100) : 0}%
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--ui-surface-2)]">
            <div
              className="vg-progress-fill"
              style={{
                width: `${batchProgress.total > 0 ? Math.min(100, Math.round((batchProgress.done / batchProgress.total) * 100)) : 0}%`,
              }}
            />
          </div>
        </div>
      )}

      {filteredSorted.length === 0 ? (
        <p className="text-sm text-[var(--ui-muted)] ui-selectable-text">
          No installed programs matched your search. Clear filters or click Refresh.
        </p>
      ) : groupedView ? (
        <div className="space-y-3">
          {tierOrder.map((tier) => {
            const items = filteredSorted.filter((app) => {
              const rep = resultsByPath[app.executable_path];
              const appTier: ProgramTierKey = rep ? rep.verdict : "unscanned";
              return appTier === tier;
            });
            if (items.length === 0) {
              return null;
            }
            const isOpen = expandedGroups[tier];
            const style = tierBadgeStyle(tier);
            return (
              <div
                key={tier}
                className="overflow-hidden rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)]"
              >
                <button
                  type="button"
                  data-testid="programs.group_header"
                  data-tier={tier}
                  aria-expanded={isOpen}
                  title={`Expand or collapse ${tierLabel(tier)} section`}
                  onClick={(): void =>
                    setExpandedGroups((prev) => ({
                      ...prev,
                      [tier]: !prev[tier],
                    }))
                  }
                  className="flex w-full items-center justify-between border-0 bg-[var(--ui-surface-2)]/70 px-4 py-3 rounded-none"
                >
                  <span className="flex items-center gap-2">
                    {isOpen ? (
                      <ChevronDown className="h-4 w-4 text-[var(--ui-muted)]" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-[var(--ui-muted)]" aria-hidden="true" />
                    )}
                    <strong className="text-sm">{tierLabel(tier)}</strong>
                    <span className="rounded-md px-2 py-0.5 text-xs font-semibold" style={style}>
                      {items.length}
                    </span>
                  </span>
                </button>
                <ExpandMorph open={isOpen}>
                  <div className="px-4">{items.map((app) => renderProgramRow(app))}</div>
                </ExpandMorph>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] px-4">
          {filteredSorted.map((app) => renderProgramRow(app))}
        </div>
      )}
    </div>
  );
}
