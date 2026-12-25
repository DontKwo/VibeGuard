import React, { useMemo, useState } from "react";
import { UI_STRINGS } from "../strings";
import type { InstalledAppCandidate, ScanReport, SeverityKind, VerdictKind } from "../types";
import { ExpandMorph } from "./MotionPrimitives";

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

function tierTone(tier: ProgramTierKey): "malicious" | "suspicious" | "clean" | "partial" {
  switch (tier) {
    case "known_malicious":
      return "malicious";
    case "suspicious":
      return "suspicious";
    case "no_threats_found":
      return "clean";
    case "not_fully_checked":
    case "unscanned":
      return "partial";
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
  resultsByPath,
  scanningPath,
  batchProgress,
  onRefresh,
  onScanOne,
  onScanBatch,
  onCancelBatch,
  onOpenDossier,
  onRunSandbox,
  onBlockNetwork,
}: {
  installedApps: InstalledAppCandidate[];
  resultsByPath: Record<string, ScanReport>;
  scanningPath: string | null;
  batchProgress: BatchProgressState | null;
  onRefresh: () => void;
  onScanOne: (app: InstalledAppCandidate) => Promise<void>;
  onScanBatch: (apps: InstalledAppCandidate[]) => Promise<void>;
  onCancelBatch: () => void;
  onOpenDossier: (report: ScanReport, exePath: string) => void;
  onRunSandbox: (exePath: string, appName: string) => void;
  onBlockNetwork: (exePath: string) => void;
}): React.ReactElement {
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [tierFilter, setTierFilter] = useState<"all" | "threats" | "clean" | "unscanned">("all");
  const [groupedView, setGroupedView] = useState<boolean>(true);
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

  const allVisibleSelected =
    filteredSorted.length > 0 && filteredSorted.every((app) => selectedPaths.has(app.executable_path));

  const toggleSelectAll = (): void => {
    if (allVisibleSelected) {
      const next = new Set(selectedPaths);
      for (const app of filteredSorted) {
        next.delete(app.executable_path);
      }
      setSelectedPaths(next);
    } else {
      const next = new Set(selectedPaths);
      for (const app of filteredSorted) {
        next.add(app.executable_path);
      }
      setSelectedPaths(next);
    }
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
    const rowExpanded = Boolean(expandedRows[app.executable_path]);
    const isScanningThis = scanningPath === app.executable_path;
    const tier: ProgramTierKey = rep ? rep.verdict : "unscanned";
    const sortedFindings = sortedFindingsFor(rep);

    return (
      <div key={app.executable_path} className="vg-program-row">
        <div className="vg-flex-between">
          <div className="vg-program-main">
            <label
              className="vg-check-target"
              title={`Select ${app.name} for batch scan`}
            >
              <input
                type="checkbox"
                data-testid="programs.select_item"
                checked={selectedPaths.has(app.executable_path)}
                aria-label={`Select ${app.name}`}
                onChange={(): void => toggleOne(app.executable_path)}
              />
            </label>
            <div className="vg-program-meta">
              <div className="vg-toolbar">
                <strong>{app.name}</strong>
                <span className="vg-badge" data-tone="partial">
                  {app.source}
                </span>
                <span className="vg-badge" data-tone={tierTone(tier)}>
                  {isScanningThis ? "Scanning..." : tierLabel(tier)}
                </span>
              </div>
              <div className="vg-mono vg-muted-xs ui-selectable-text">{app.executable_path}</div>
              {app.resolved_via && (
                <div className="vg-mono vg-muted-xs ui-selectable-text">
                  Resolved shortcut or link: {app.resolved_via}
                </div>
              )}
            </div>
          </div>

          <div className="vg-toolbar">
            <button
              type="button"
              data-testid="programs.scan_one"
              disabled={isBusy}
              title={UI_STRINGS.tooltips.programsScanOne}
              onClick={(): void => {
                void onScanOne(app);
              }}
            >
              {isScanningThis ? "Scanning..." : "Scan"}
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
                {rowExpanded ? "Hide report" : "View report"}
              </button>
            )}
          </div>
        </div>

        {rep && (
          <ExpandMorph open={rowExpanded}>
            <div className="vg-program-details vg-stack-sm">
              <div className="vg-mono vg-muted-xs ui-selectable-text">
                {rep.detected_type} | {rep.size_bytes} bytes | SHA-256: {rep.sha256}
              </div>
              <ul className="vg-list-reasons">
                {rep.reasons.map((reason) => (
                  <li key={reason} className="ui-selectable-text">
                    {reason}
                  </li>
                ))}
              </ul>
              {sortedFindings.slice(0, 6).map((f, idx) => (
                <div key={`${f.id}-${idx}`} className="vg-muted-xs ui-selectable-text">
                  <strong>[{f.severity}] {f.title}:</strong> {f.detail}
                </div>
              ))}
              <div className="vg-toolbar">
                <button
                  type="button"
                  data-testid="programs.open_dossier"
                  className="ui-btn-primary"
                  title={UI_STRINGS.tooltips.programsOpenDossier}
                  onClick={(): void => onOpenDossier(rep, app.executable_path)}
                >
                  Open full dossier
                </button>
                <button
                  type="button"
                  data-testid="programs.sandbox_btn"
                  title={UI_STRINGS.tooltips.quickSandbox}
                  onClick={(): void => onRunSandbox(app.executable_path, app.name)}
                >
                  Run in Sandbox
                </button>
                <button
                  type="button"
                  data-testid="programs.block_net_btn"
                  title={UI_STRINGS.tooltips.quickBlockNet}
                  onClick={(): void => onBlockNetwork(app.executable_path)}
                >
                  Block Network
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
    <div className="vg-panel vg-stack-sm" data-testid="programs.panel">
      <div className="vg-guide-banner ui-selectable-text">{UI_STRINGS.pageGuides.checkPrograms}</div>

      <div className="vg-toolbar">
        <span className="vg-badge" data-tone="malicious">
          Malicious: {counts.known_malicious}
        </span>
        <span className="vg-badge" data-tone="suspicious">
          Suspicious: {counts.suspicious}
        </span>
        <span className="vg-badge" data-tone="partial">
          Partial: {counts.not_fully_checked}
        </span>
        <span className="vg-badge" data-tone="clean">
          Clean: {counts.no_threats_found}
        </span>
        <span className="vg-badge" data-tone="partial">
          Not scanned: {counts.unscanned}
        </span>
      </div>

      <div className="vg-toolbar">
        <input
          id="programs.search"
          data-testid="programs.search"
          type="search"
          value={searchQuery}
          aria-label="Filter installed programs"
          placeholder="Filter by program name, executable path, or source..."
          onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setSearchQuery(ev.target.value)}
          className="vg-input-grow"
        />
        <select
          id="programs.filter"
          data-testid="programs.filter"
          aria-label="Filter by verdict"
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
          {groupedView ? "Switch to flat list" : "Group by severity"}
        </button>
        <button
          type="button"
          data-testid="programs.refresh"
          disabled={isBusy}
          title={UI_STRINGS.tooltips.programsRefresh}
          onClick={onRefresh}
        >
          Refresh list
        </button>
      </div>

      <div className="vg-toolbar">
        <button
          type="button"
          data-testid="programs.select_all"
          title={UI_STRINGS.tooltips.programsSelectAll}
          onClick={toggleSelectAll}
        >
          {allVisibleSelected ? "Clear selection" : `Select all (${filteredSorted.length})`}
        </button>
        <button
          type="button"
          data-testid="programs.scan_selected"
          disabled={isBusy || selectedApps.length === 0}
          title={UI_STRINGS.tooltips.programsScanSelected}
          onClick={(): void => {
            void onScanBatch(selectedApps);
          }}
        >
          Scan selected ({selectedApps.length})
        </button>
        <button
          type="button"
          data-testid="programs.scan_all"
          className="ui-btn-primary"
          disabled={isBusy || filteredSorted.length === 0}
          title={UI_STRINGS.tooltips.programsScanAll}
          onClick={(): void => {
            void onScanBatch(filteredSorted);
          }}
        >
          Scan all ({filteredSorted.length})
        </button>
        {batchProgress?.active && (
          <button
            type="button"
            data-testid="programs.cancel"
            className="ui-btn-danger"
            title={UI_STRINGS.tooltips.programsCancelScan}
            onClick={onCancelBatch}
          >
            Stop batch scan
          </button>
        )}
      </div>

      {batchProgress && (
        <div className="vg-panel vg-stack-sm" role="status">
          <div className="vg-flex-between">
            <strong>
              {batchProgress.active
                ? `Scanning ${batchProgress.done} of ${batchProgress.total}: ${batchProgress.currentName}`
                : `Completed batch scan of ${batchProgress.done} program(s)`}
            </strong>
            <span className="vg-mono vg-muted-sm">
              {batchProgress.total > 0 ? Math.round((batchProgress.done / batchProgress.total) * 100) : 0}%
            </span>
          </div>
          <div className="vg-progress-track">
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
        <p className="vg-muted-sm ui-selectable-text">
          No installed programs matched the current filter. Try clearing the search box or click Refresh list.
        </p>
      ) : groupedView ? (
        <div className="vg-stack-sm">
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
            return (
              <div key={tier} className="vg-accordion">
                <button
                  type="button"
                  data-testid="programs.group_header"
                  data-tier={tier}
                  className="vg-accordion-header"
                  aria-expanded={isOpen}
                  title={`Expand or collapse ${tierLabel(tier)} section`}
                  onClick={(): void =>
                    setExpandedGroups((prev) => ({
                      ...prev,
                      [tier]: !prev[tier],
                    }))
                  }
                >
                  <span className="vg-toolbar">
                    <strong>{tierLabel(tier)}</strong>
                    <span className="vg-badge" data-tone={tierTone(tier)}>
                      {items.length}
                    </span>
                  </span>
                  <span className="vg-muted-sm">{isOpen ? "Collapse" : "Expand"}</span>
                </button>
                <ExpandMorph open={isOpen}>
                  <div className="vg-stack-sm vg-accordion-body">
                    {items.map((app) => renderProgramRow(app))}
                  </div>
                </ExpandMorph>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="vg-stack-sm">{filteredSorted.map((app) => renderProgramRow(app))}</div>
      )}
    </div>
  );
}
